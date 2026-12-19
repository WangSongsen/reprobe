// ---------------------------------------------------------------------------
// 最小 RTSP client：每次调用一次 DESCRIBE attempt
//
// 不变量（design §9 / §9.1）：
//  - 只写入 DESCRIBE 请求行，绝不写其他。
//  - 每次 attempt 都打开全新连接；client 不保留任何 socket 状态。
//  - connect 与每次读取 round trip 都受注入的 budget 约束
//    （每次 attempt 3 秒）；绝不自动重试。
//  - socket 在每条退出路径上都会被销毁，包括错误与
//    deadline。
//  - 绝不跟随 redirect（带 Location 的 3xx）。
//  - latency 用单调时钟测量，在 dial 之前开始计时。
//  - Basic（或任何非 Digest）challenge 绝不产生 Authorization header
//    （SAF-003）；其 outcome 是 unsupported_auth。
//
// dial 函数被注入，使测试可以用 spy socket 驱动 transport；
// 默认实现使用 node:net 连接。
// ---------------------------------------------------------------------------

import net from 'node:net';
import { performance } from 'node:perf_hooks';

import { DigestParseError, decideAuth, generateAuthorization } from './digest.js';
import { ResponseAccumulator, RtspParseError, type RtspResponse } from './parser.js';

export const DEFAULT_USER_AGENT = 'reprobe-rtsp-evidence/0.1.0';

// 受限的错误分类体系（design §6.2）。client 只产生 transport/protocol
// 子集（deadline_exceeded、dns_failure、connection_refused、
// connection_reset、io_error、malformed_rtsp、challenge_mismatch）。
// unsupported_auth_scheme、invalid_sdp 与 unexpected_status 是为
// probe 层预留的前置声明，由 probe 层从 client 的 outcome
// 推导：不支持的 scheme 表现为 'unsupported_auth' outcome 类型
// （绝不作为 error class），SDP 有效性与状态码 verdict 是
// probe 层的判断。client 从不产生
// 这三个成员。
export type RtspErrorClass =
  | 'deadline_exceeded'
  | 'dns_failure'
  | 'connection_refused'
  | 'connection_reset'
  | 'io_error'
  | 'malformed_rtsp'
  | 'challenge_mismatch'
  | 'unsupported_auth_scheme'
  | 'invalid_sdp'
  | 'unexpected_status';

export interface DescribeTarget {
  readonly host: string; // RTSP URI / Host 语义使用的原始 host
  readonly connectHost?: string; // 要 dial 的被 pin 地址（默认等于 host）
  readonly port: number;
  readonly path: string;
}

export interface DigestCredential {
  readonly username: string;
  readonly password: string;
}

// 已连接 socket 的窄结构视图；net.Socket 满足该接口。
export interface SocketLike {
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  once(event: 'end', listener: () => void): unknown;
  once(event: 'error', listener: (error: Error) => void): unknown;
  off(event: 'data', listener: (chunk: Buffer) => void): unknown;
  off(event: 'end', listener: () => void): unknown;
  off(event: 'error', listener: (error: Error) => void): unknown;
  write(chunk: Buffer): boolean;
  destroy(error?: Error): unknown;
}

export interface DescribeOptions {
  readonly roundTripTimeoutMs: number;
  readonly dial?: (connectHost: string, port: number) => Promise<SocketLike>;
  readonly now?: () => number;
  readonly userAgent?: string;
}

export type DescribeOutcome =
  | {
      readonly kind: 'response';
      readonly statusCode: number;
      readonly headers: ReadonlyMap<string, readonly string[]>;
      readonly body: Buffer;
      readonly latencyMs: number;
      readonly requestsSent: number;
      // 本次 attempt 消耗了 Digest challenge 时存在（执行了带认证的
      // 重发）。probe 对该 realm 取 fingerprint 以便跨 attempt 比较；
      // 匿名请求和从未触发带认证重发的
      // 响应中此字段缺席。
      readonly challengeRealm?: string;
    }
  | {
      readonly kind: 'unsupported_auth';
      readonly scheme: string;
      readonly statusCode: number;
      readonly latencyMs: number;
      readonly requestsSent: number;
    }
  | {
      readonly kind: 'error';
      readonly errorClass: RtspErrorClass;
      readonly message: string;
      readonly latencyMs: number;
    };

class DeadlineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DeadlineError';
  }
}

class PrematureEndError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PrematureEndError';
  }
}

const DIAL_DNS_CODES: ReadonlySet<string> = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ENODATA']);

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

export async function performDescribe(
  target: DescribeTarget,
  credential: DigestCredential | null,
  options: DescribeOptions,
): Promise<DescribeOutcome> {
  const now = options.now ?? (() => performance.now());
  const startedAt = now();
  const connectHost = target.connectHost ?? target.host;
  let socket: SocketLike | null = null;

  try {
    socket = await dialWithDeadline(connectHost, target.port, options);
    const uri = buildRtspUri(target);
    const send = (cseq: number, authorization: string | null): Buffer => {
      const lines = [
        `DESCRIBE ${uri} RTSP/1.0`,
        `CSeq: ${cseq}`,
        `User-Agent: ${options.userAgent ?? DEFAULT_USER_AGENT}`,
        'Accept: application/sdp',
      ];
      if (authorization !== null) lines.push(`Authorization: ${authorization}`);
      return Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1');
    };

    let requestsSent = 0;
    const first = await performRoundTrip(socket, send(1, null), options.roundTripTimeoutMs);
    requestsSent += 1;

    if (first.statusLine.statusCode === 401 && credential !== null) {
      const decision = decideAuth(first.headers.get('www-authenticate') ?? []);
      if (decision.kind === 'digest') {
        const authorization = generateAuthorization({
          username: credential.username,
          password: credential.password,
          method: 'DESCRIBE',
          uri,
          challenge: decision.challenge,
        });
        const second = await performRoundTrip(socket, send(2, authorization), options.roundTripTimeoutMs);
        requestsSent += 1;
        return toResponseOutcome(second, now, startedAt, requestsSent, decision.challenge.realm);
      }
      if (decision.kind === 'unsupported') {
        // 仅 Basic（或其他不支持的 scheme）：绝不发送 credential。
        return {
          kind: 'unsupported_auth',
          scheme: decision.schemes[0] ?? 'unknown',
          statusCode: first.statusLine.statusCode,
          latencyMs: Math.round(Math.max(0, now() - startedAt)),
          requestsSent,
        };
      }
      if (decision.kind === 'conflict') {
        return {
          kind: 'error',
          errorClass: 'challenge_mismatch',
          message: decision.message,
          latencyMs: Math.round(Math.max(0, now() - startedAt)),
        };
      }
      // 'none'：一个不带任何 challenge 的 401。返回原始响应，
      // 交由编排层归类（protocol_error）。
    }

    return toResponseOutcome(first, now, startedAt, requestsSent);
  } catch (error) {
    return classifyError(error, now, startedAt);
  } finally {
    // 每条退出路径 —— 成功、失败、超时、异常 —— 都会销毁 socket。
    // attempt 之间绝不共享连接。
    socket?.destroy();
  }
}

function toResponseOutcome(
  response: RtspResponse,
  now: () => number,
  startedAt: number,
  requestsSent: number,
  challengeRealm?: string,
): DescribeOutcome {
  return {
    kind: 'response',
    statusCode: response.statusLine.statusCode,
    headers: response.headers,
    body: response.body,
    latencyMs: Math.round(Math.max(0, now() - startedAt)),
    requestsSent,
    ...(challengeRealm === undefined ? {} : { challengeRealm }),
  };
}

function buildRtspUri(target: DescribeTarget): string {
  const host = target.host.includes(':') ? `[${target.host}]` : target.host;
  return `rtsp://${host}:${target.port}${target.path}`;
}

// ---------------------------------------------------------------------------
// 带 connect deadline 的 dial
// ---------------------------------------------------------------------------

async function dialWithDeadline(
  connectHost: string,
  port: number,
  options: DescribeOptions,
): Promise<SocketLike> {
  const dial = options.dial ?? defaultDial;
  // dial 的同步抛出会传播到 performDescribe 的归类器。
  const pending = Promise.resolve(dial(connectHost, port));

  return await new Promise<SocketLike>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // deadline 之后才连上的 socket 仍然必须被销毁。
      pending.then(
        (socket) => socket.destroy(),
        () => undefined,
      );
      reject(new DeadlineError('connect deadline exceeded'));
    }, options.roundTripTimeoutMs);
    timer.unref?.();

    pending.then(
      (socket) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(socket);
      },
      (error: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}

function defaultDial(host: string, port: number): Promise<SocketLike> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const onError = (error: Error): void => reject(error);
    socket.once('connect', () => {
      // 连接建立后，错误处理归 round-trip 层所有。
      socket.removeListener('error', onError);
      resolve(socket as unknown as SocketLike);
    });
    socket.once('error', onError);
  });
}

// ---------------------------------------------------------------------------
// 一次有界 request/response round trip，支持分片读取
// ---------------------------------------------------------------------------

function performRoundTrip(
  socket: SocketLike,
  request: Buffer,
  budgetMs: number,
): Promise<RtspResponse> {
  return new Promise((resolve, reject) => {
    const accumulator = new ResponseAccumulator();
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('error', onError);
    };
    const succeed = (response: RtspResponse): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(response);
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    const onData = (chunk: Buffer): void => {
      if (settled) return;
      try {
        accumulator.push(chunk);
      } catch (error) {
        fail(error instanceof Error ? error : new Error(String(error)));
        return;
      }
      if (accumulator.isComplete) succeed(accumulator.response());
    };
    const onEnd = (): void => {
      fail(new PrematureEndError('connection closed before the response completed'));
    };
    const onError = (arg: unknown): void => {
      fail(arg instanceof Error ? arg : new Error('socket error'));
    };

    const timer = setTimeout(() => {
      fail(new DeadlineError('read deadline exceeded'));
    }, budgetMs);
    timer.unref?.();

    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('error', onError);
    try {
      socket.write(request);
    } catch (error) {
      fail(error instanceof Error ? error : new Error('socket write failed'));
    }
  });
}

// ---------------------------------------------------------------------------
// 错误归类（静态消息：不含秘密，不回显原始响应）
// ---------------------------------------------------------------------------

function classifyError(
  error: unknown,
  now: () => number,
  startedAt: number,
): DescribeOutcome {
  const latencyMs = Math.round(Math.max(0, now() - startedAt));
  if (error instanceof RtspParseError) {
    return { kind: 'error', errorClass: 'malformed_rtsp', message: 'malformed RTSP response', latencyMs };
  }
  if (error instanceof DigestParseError) {
    return { kind: 'error', errorClass: 'challenge_mismatch', message: 'malformed Digest challenge', latencyMs };
  }
  if (error instanceof DeadlineError) {
    return { kind: 'error', errorClass: 'deadline_exceeded', message: 'RTSP deadline exceeded', latencyMs };
  }
  if (error instanceof PrematureEndError) {
    return { kind: 'error', errorClass: 'malformed_rtsp', message: 'RTSP response truncated', latencyMs };
  }
  const code = (error as { code?: unknown } | null)?.code;
  if (code === 'ECONNREFUSED') {
    return { kind: 'error', errorClass: 'connection_refused', message: 'connection refused', latencyMs };
  }
  if (code === 'ECONNRESET') {
    return { kind: 'error', errorClass: 'connection_reset', message: 'connection reset', latencyMs };
  }
  if (typeof code === 'string' && DIAL_DNS_CODES.has(code)) {
    return { kind: 'error', errorClass: 'dns_failure', message: 'address resolution failed', latencyMs };
  }
  return { kind: 'error', errorClass: 'io_error', message: 'RTSP transport error', latencyMs };
}
