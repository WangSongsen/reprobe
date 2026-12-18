// ---------------------------------------------------------------------------
// Minimal RTSP client: one DESCRIBE attempt per call
//
// Invariants (design §9 / §9.1):
//  - Only DESCRIBE request lines are ever written.
//  - Every attempt opens a fresh connection; the client keeps no socket state.
//  - The connect and each read round trip are bounded by the injected budget
//    (3s/attempt); no automatic retries, ever.
//  - The socket is destroyed on every exit path, including errors and
//    deadlines.
//  - Redirects (3xx with Location) are never followed.
//  - latency is measured on a monotonic clock, started BEFORE dialing.
//  - Basic (or any non-Digest) challenges never produce an Authorization
//    header (SAF-003); the outcome is unsupported_auth.
//
// The dial function is injected so tests can drive the transport with a
// spy socket; the default implementation connects with node:net.
// ---------------------------------------------------------------------------

import net from 'node:net';
import { performance } from 'node:perf_hooks';

import { DigestParseError, decideAuth, generateAuthorization } from './digest.js';
import { ResponseAccumulator, RtspParseError, type RtspResponse } from './parser.js';

export const DEFAULT_USER_AGENT = 'reprobe-rtsp-evidence/0.1.0';

// Restricted error taxonomy (design §6.2). The client only produces the
// transport/protocol subset (deadline_exceeded, dns_failure,
// connection_refused, connection_reset, io_error, malformed_rtsp,
// challenge_mismatch). unsupported_auth_scheme, invalid_sdp and
// unexpected_status are forward declarations for the probe layer, which
// derives them from the client's outcomes: an unsupported scheme surfaces
// as the 'unsupported_auth' outcome kind (never as an error class), and
// SDP validity / status-code verdicts are probe-level judgments. The
// client never emits these three members.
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
  readonly host: string; // original host for RTSP URI / Host semantics
  readonly connectHost?: string; // pinned address to dial (defaults to host)
  readonly port: number;
  readonly path: string;
}

export interface DigestCredential {
  readonly username: string;
  readonly password: string;
}

// Narrow structural view of a connected socket; net.Socket satisfies it.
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
      // Present when a Digest challenge was consumed on this attempt (an
      // authenticated resend ran). The probe fingerprints this realm for
      // cross-attempt comparability; it is absent for anonymous requests
      // and for responses that never triggered an authenticated resend.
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
// Entry point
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
        // Basic-only (or other unsupported scheme): never send credentials.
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
      // 'none': a 401 without any challenge. Return the raw response and let
      // the orchestration classify it (protocol_error).
    }

    return toResponseOutcome(first, now, startedAt, requestsSent);
  } catch (error) {
    return classifyError(error, now, startedAt);
  } finally {
    // Every exit path — success, failure, timeout, exception — destroys the
    // socket. Attempts never share connections.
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
// Dialing with a connect deadline
// ---------------------------------------------------------------------------

async function dialWithDeadline(
  connectHost: string,
  port: number,
  options: DescribeOptions,
): Promise<SocketLike> {
  const dial = options.dial ?? defaultDial;
  // A synchronous throw from dial propagates to performDescribe's classifier.
  const pending = Promise.resolve(dial(connectHost, port));

  return await new Promise<SocketLike>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // A socket that connects after the deadline must still be destroyed.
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
      // The round-trip layer owns error handling once connected.
      socket.removeListener('error', onError);
      resolve(socket as unknown as SocketLike);
    });
    socket.once('error', onError);
  });
}

// ---------------------------------------------------------------------------
// One bounded request/response round trip with fragmented reads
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
// Error classification (static messages: no secrets, no raw response echoes)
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
