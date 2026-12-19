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
  // 单次往返超时
  | 'deadline_exceeded'
  // 目标解析失败
  | 'dns_failure'
  // 连接被拒
  | 'connection_refused'
  // 连接被重置
  | 'connection_reset'
  // 其他 IO 错误
  | 'io_error'
  // RTSP 响应畸形
  | 'malformed_rtsp'
  // Digest 挑战不匹配（如空 nonce）
  | 'challenge_mismatch'
  // 不支持的认证方案
  | 'unsupported_auth_scheme'
  // SDP 缺失或无效
  | 'invalid_sdp'
  // 意外状态码（非 200 / 401）
  | 'unexpected_status';

export interface DescribeTarget {
  readonly host: string; // RTSP URI / Host 语义使用的原始 host
  readonly connectHost?: string; // 要 dial 的被 pin 地址（默认等于 host）
  // 目标端口
  readonly port: number;
  // RTSP 路径（如 /stream），以 / 开头
  readonly path: string;
}

export interface DigestCredential {
  // 认证用户名（Digest Authorization 头使用）
  readonly username: string;
  // 认证密码（仅用于 Digest response 计算；绝不进入日志或证据链）
  readonly password: string;
}

// 已连接 socket 的窄结构视图；net.Socket 满足该接口。
export interface SocketLike {
  // 事件订阅窄视图：只覆盖 probe 需要的 data / end / error 三种事件
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  once(event: 'end', listener: () => void): unknown;
  once(event: 'error', listener: (error: Error) => void): unknown;
  off(event: 'data', listener: (chunk: Buffer) => void): unknown;
  off(event: 'end', listener: () => void): unknown;
  off(event: 'error', listener: (error: Error) => void): unknown;
  // 写请求字节；返回是否立即 flush（与 net.Socket 语义一致）
  write(chunk: Buffer): boolean;
  // 销毁 socket；performDescribe 的每条退出路径（含错误与 deadline）都必须调用
  destroy(error?: Error): unknown;
}

export interface DescribeOptions {
  // 本次 attempt 的 dial/读取往返超时预算（v1 固定 3000ms）
  readonly roundTripTimeoutMs: number;
  // dial 注入；缺省使用 node:net 直连
  readonly dial?: (connectHost: string, port: number) => Promise<SocketLike>;
  // 单调时钟注入（默认 performance.now）
  readonly now?: () => number;
  // User-Agent 注入；缺省 DEFAULT_USER_AGENT
  readonly userAgent?: string;
}

export type DescribeOutcome =
  // 收到完整响应（状态码 verdict 与 SDP 有效性由 probe 层归类）
  | {
      readonly kind: 'response';
      // RTSP 状态码（如 401 / 200）
      readonly statusCode: number;
      // 响应 header 表（小写 key，同名字段保留多值）
      readonly headers: ReadonlyMap<string, readonly string[]>;
      // 响应 body（按 Content-Length 截取）
      readonly body: Buffer;
      // 从 dial 前到响应解析的耗时（整数毫秒，单调时钟）
      readonly latencyMs: number;
      // 本次 attempt 实际发出的请求数（带认证重发时为 2，否则为 1）
      readonly requestsSent: number;
      // 本次 attempt 消耗了 Digest challenge 时存在（执行了带认证的
      // 重发）。probe 对该 realm 取 fingerprint 以便跨 attempt 比较；
      // 匿名请求和从未触发带认证重发的
      // 响应中此字段缺席。
      readonly challengeRealm?: string;
    }
  // 目标只提供不支持的认证方案（如 Basic）；凭据绝不发送（SAF-003）
  | {
      readonly kind: 'unsupported_auth';
      // 目标要求的认证方案名（小写 token，如 basic）
      readonly scheme: string;
      // 触发该 outcome 的响应状态码（通常为 401）
      readonly statusCode: number;
      // 从 dial 前到响应解析的耗时（整数毫秒，单调时钟）
      readonly latencyMs: number;
      // 本次 attempt 实际发出的请求数（恒为 1，绝不带认证重发）
      readonly requestsSent: number;
    }
  // transport / protocol 错误
  | {
      readonly kind: 'error';
      // 受限错误分类（client 只产生 transport/protocol 子集）
      readonly errorClass: RtspErrorClass;
      // 静态错误消息（不含秘密，不回显原始响应字节）
      readonly message: string;
      // 从 dial 前到失败的耗时（整数毫秒，单调时钟）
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
