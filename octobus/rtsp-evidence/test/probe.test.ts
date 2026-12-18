import { createHmac } from 'node:crypto';
import { EventEmitter } from 'node:events';

import { describe, expect, it, vi } from 'vitest';
import { timestampFromDate } from '@bufbuild/protobuf/wkt';

import {
  AttemptKind,
  AttemptOutcome,
  AuthScheme,
  ErrorClass,
  type Attempt,
} from '../../../gen/ts/reprobe/v1/reprobe_pb.js';
import {
  generateNegativePassword,
  runProbe,
  type ProbeInput,
  type ProbeResult,
} from '../src/probe.js';
import type { DescribeTarget, SocketLike } from '../src/rtsp/client.js';

// ---------------------------------------------------------------------------
// fake socket: records writes and lets the test drive the server side
// ---------------------------------------------------------------------------

class MockSocket implements SocketLike {
  readonly writes: Buffer[] = [];
  destroyCalls = 0;
  onWrite: (() => void) | null = null;
  private readonly emitter = new EventEmitter();

  on(event: 'data', listener: (chunk: Buffer) => void): unknown {
    this.emitter.on(event, listener);
    return this;
  }

  once(event: 'end', listener: () => void): unknown;
  once(event: 'error', listener: (error: Error) => void): unknown;
  once(event: 'end' | 'error', listener: (...args: never[]) => void): unknown {
    this.emitter.once(event, listener as (...args: any[]) => void);
    return this;
  }

  off(event: 'data', listener: (chunk: Buffer) => void): unknown;
  off(event: 'end', listener: () => void): unknown;
  off(event: 'error', listener: (error: Error) => void): unknown;
  off(event: 'data' | 'end' | 'error', listener: (...args: never[]) => void): unknown {
    this.emitter.off(event, listener as (...args: any[]) => void);
    return this;
  }

  write(chunk: Buffer): boolean {
    this.writes.push(Buffer.from(chunk));
    this.onWrite?.();
    return true;
  }

  destroy(_error?: Error): unknown {
    this.destroyCalls += 1;
    this.emitter.emit('close');
    return this;
  }

  send(data: string | Buffer): void {
    this.emitter.emit('data', Buffer.from(data));
  }

  writtenText(): string {
    return Buffer.concat(this.writes).toString('latin1');
  }
}

function respondToNextWrite(socket: MockSocket, response: string | Buffer): void {
  socket.onWrite = () => {
    socket.onWrite = null;
    setImmediate(() => socket.send(response));
  };
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const HOST = 'cam1.example';
const PINNED = '203.0.113.7';

const TARGET: DescribeTarget = Object.freeze({
  host: HOST,
  connectHost: PINNED,
  port: 8554,
  path: '/stream',
});

const CRED = Object.freeze({
  username: 'operator1',
  password: 'hunter2',
  scopeId: 'docker-lab',
  target: Object.freeze({ host: HOST, port: 8554, path: '/stream' }),
});

const SDP_BODY = 'v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\ns=lab\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n';

const FIXED_TIME = timestampFromDate(new Date('2026-12-16T00:00:00Z'));

function response(statusLine: string, headers: readonly string[], body = ''): Buffer {
  const raw = Buffer.from(body, 'utf8');
  const head = [statusLine, ...headers, `Content-Length: ${raw.length}`, '', ''].join('\r\n');
  return Buffer.concat([Buffer.from(head, 'latin1'), raw]);
}

const RESPONSE_401_DIGEST = response('RTSP/1.0 401 Unauthorized', [
  'CSeq: 1',
  'WWW-Authenticate: Digest realm="lab", nonce="abc123", qop="auth"',
]);

const RESPONSE_401_BASIC = response('RTSP/1.0 401 Unauthorized', [
  'CSeq: 1',
  'WWW-Authenticate: Basic realm="camera"',
]);

const RESPONSE_200 = response('RTSP/1.0 200 OK', ['CSeq: 1', 'Content-Type: application/sdp'], SDP_BODY);

const SECRETS = ['operator1', 'hunter2', 'cam1.example'];

function assertNoSecrets(text: string): void {
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret);
  }
}

// proto-es v2 messages carry bigint seconds/nanos in Timestamp fields.
function stringify(value: unknown): string {
  return JSON.stringify(value, (_key, member) =>
    typeof member === 'bigint' ? member.toString() : member,
  );
}

function realmFingerprint(realm: string): string {
  return `hmac-sha256:v1:${createHmac('sha256', 'test-hmac-key').update(realm).digest('hex')}`;
}

// ---------------------------------------------------------------------------
// driver: scripted sockets per dial, dial spy
// ---------------------------------------------------------------------------

type Script = (socket: MockSocket) => void;

interface Driver {
  dial: (connectHost: string, port: number) => Promise<SocketLike>;
  readonly dialCalls: string[];
  readonly sockets: MockSocket[];
}

function makeDriver(...scripts: Script[]): Driver {
  const driver: Driver = {
    dialCalls: [],
    sockets: [],
    dial: async () => {
      throw new Error('driver not wired');
    },
  };
  driver.dial = async (connectHost: string) => {
    driver.dialCalls.push(connectHost);
    const socket = new MockSocket();
    driver.sockets.push(socket);
    scripts[driver.sockets.length - 1]?.(socket);
    return socket;
  };
  return driver;
}

const rejectDigest: Script = (socket) => respondToNextWrite(socket, RESPONSE_401_DIGEST);
const acceptSdp: Script = (socket) => respondToNextWrite(socket, RESPONSE_200);

function digestFlow(second: Buffer | string): Script {
  return (socket) => {
    let step = 0;
    socket.onWrite = () => {
      const chunk = step === 0 ? RESPONSE_401_DIGEST : second;
      step += 1;
      setImmediate(() => socket.send(chunk));
    };
  };
}

function baseInput(overrides: Partial<ProbeInput> = {}, ...scripts: Script[]): { driver: Driver; input: ProbeInput } {
  const driver = makeDriver(...scripts);
  const input: ProbeInput = {
    target: TARGET,
    credential: CRED,
    roundTripTimeoutMs: 3000,
    totalTimeoutMs: 20000,
    runId: 'run-20261216-001',
    evidenceId: 'ev-test-0001',
    fingerprintKeyId: 'v1',
    fingerprintKey: 'test-hmac-key',
    targetFingerprint: `hmac-sha256:v1:${'ab'.repeat(32)}`,
    collectorVersion: 'rtsp-evidence-0.1.0',
    collectedAt: FIXED_TIME,
    dial: driver.dial,
    ...overrides,
  };
  return { driver, input };
}

function attemptShape(attempt: Attempt): unknown {
  return {
    kind: attempt.kind,
    outcome: attempt.outcome,
    rtspStatus: attempt.rtspStatus,
    authScheme: attempt.authScheme,
    realmFingerprint: attempt.realmFingerprint,
    sdpValid: attempt.sdpValid,
    errorClass: attempt.errorClass,
    latencyMs: attempt.latencyMs,
  };
}

// ---------------------------------------------------------------------------
// causal sequence and bundle assembly
// ---------------------------------------------------------------------------

describe('runProbe: causal three-attempt sequence', () => {
  it('runs anonymous → historical → negative and assembles a §6.2 EvidenceBundle', async () => {
    const { driver, input } = baseInput(
      {},
      rejectDigest,
      digestFlow(RESPONSE_200),
      digestFlow(RESPONSE_401_DIGEST),
    );

    const result: ProbeResult = await runProbe(input);

    expect(result.outcome).toBe('complete');
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);

    const bundle = result.bundle;
    expect(bundle.schemaVersion).toBe('reprobe.evidence.v1');
    expect(bundle.evidenceId).toBe('ev-test-0001');
    expect(bundle.runId).toBe('run-20261216-001');
    expect(bundle.fingerprintKeyId).toBe('v1');
    expect(bundle.targetFingerprint).toBe(input.targetFingerprint);
    expect(bundle.collectorVersion).toBe('rtsp-evidence-0.1.0');
    expect(bundle.collectedAt).toEqual(FIXED_TIME);
    expect(bundle.probe).toMatchObject({
      protocol: 'rtsp',
      method: 'DESCRIBE',
      timeoutMs: 3000,
      credentialGroups: 3,
      maxNetworkRoundTrips: 6,
    });

    expect(bundle.attempts).toHaveLength(3);
    const [anonymous, historical, negative] = bundle.attempts.map((a) => attemptShape(a as Attempt));

    // The wire contract is proto3: Attempt.latency_ms is uint32. A
    // fractional performance.now() delta makes daemon-side toBinary throw
    // ("invalid uint32"), which surfaces as a 500 "Error serializing
    // response" after a perfectly good probe (live-verified). Every
    // emitted latency must therefore be an integer.
    for (const attempt of bundle.attempts) {
      if (attempt.latencyMs !== undefined) {
        expect(Number.isInteger(attempt.latencyMs)).toBe(true);
      }
    }
    expect(Number.isInteger(result.elapsedMs)).toBe(true);

    expect(anonymous).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.REJECTED,
      rtspStatus: 401,
      authScheme: AuthScheme.DIGEST,
      realmFingerprint: realmFingerprint('lab'),
      sdpValid: undefined,
      errorClass: undefined,
      latencyMs: expect.any(Number),
    });
    expect(historical).toEqual({
      kind: AttemptKind.HISTORICAL_CREDENTIAL,
      outcome: AttemptOutcome.ACCEPTED,
      rtspStatus: 200,
      authScheme: AuthScheme.DIGEST,
      realmFingerprint: realmFingerprint('lab'),
      sdpValid: true,
      errorClass: undefined,
      latencyMs: expect.any(Number),
    });
    expect(negative).toEqual({
      kind: AttemptKind.NEGATIVE_CONTROL,
      outcome: AttemptOutcome.REJECTED,
      rtspStatus: 401,
      authScheme: AuthScheme.DIGEST,
      realmFingerprint: realmFingerprint('lab'),
      sdpValid: undefined,
      errorClass: undefined,
      latencyMs: expect.any(Number),
    });

    // Attempt ids are stable, identifier-shaped and unique.
    expect(bundle.attempts.map((a) => a.id)).toEqual([
      'ev-anonymous',
      'ev-historical',
      'ev-negative',
    ]);

    // Every attempt dials the pinned address, never the raw hostname.
    expect(driver.dialCalls).toEqual([PINNED, PINNED, PINNED]);
    // Attempts never share a connection.
    expect(new Set(driver.sockets).size).toBe(3);
    for (const socket of driver.sockets) {
      expect(socket.destroyCalls).toBeGreaterThanOrEqual(1);
    }

    // No secrets, credential values or raw targets anywhere in the bundle.
    assertNoSecrets(stringify(result));
    // The historical password must never reach the wire (Digest hashes it).
    for (const socket of driver.sockets) {
      expect(socket.writtenText()).not.toContain(CRED.password);
    }
  });

  it('stops immediately when anonymous access is accepted', async () => {
    const randomPassword = vi.fn((historical: string) => `neg-${historical}-ctrl`);
    const { driver, input } = baseInput({ randomPassword }, acceptSdp);

    const result = await runProbe(input);

    expect(result.outcome).toBe('complete');
    expect(result.bundle.attempts).toHaveLength(1);
    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.ACCEPTED,
      rtspStatus: 200,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: true,
      errorClass: undefined,
      latencyMs: expect.any(Number),
    });
    // Historical and negative groups were never started.
    expect(driver.dialCalls).toHaveLength(1);
    expect(randomPassword).not.toHaveBeenCalled();
  });

  it('uses the historical username with a fresh random password for the negative control', async () => {
    const randomPassword = vi.fn((historical: string) => `neg-ctrl-for-${historical}`);
    const { driver, input } = baseInput(
      { randomPassword },
      rejectDigest,
      digestFlow(RESPONSE_200),
      digestFlow(RESPONSE_401_DIGEST),
    );

    await runProbe(input);

    expect(randomPassword).toHaveBeenCalledTimes(1);
    expect(randomPassword).toHaveBeenCalledWith(CRED.password);
    expect(randomPassword.mock.results[0]?.value).not.toBe(CRED.password);

    // The two authenticated attempts share the username and differ in their
    // Digest response (password differs), so the control is causal.
    const historicalText = driver.sockets[1]?.writtenText() ?? '';
    const negativeText = driver.sockets[2]?.writtenText() ?? '';
    const responses = (text: string): string[] =>
      [...text.matchAll(/response="([0-9a-f]+)"/g)].map((match) => match[1] as string);
    expect(historicalText).toContain('username="operator1"');
    expect(negativeText).toContain('username="operator1"');
    expect(responses(negativeText)).toHaveLength(1);
    expect(responses(historicalText)).toHaveLength(1);
    expect(responses(negativeText)[0]).not.toBe(responses(historicalText)[0]);
  });

  it('records unsupported_auth for a Basic-only target and never writes Authorization', async () => {
    const { driver, input } = baseInput({}, (socket) => respondToNextWrite(socket, RESPONSE_401_BASIC));

    const result = await runProbe(input);

    expect(result.outcome).toBe('inconclusive');
    expect(result.bundle.attempts).toHaveLength(1);
    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.UNSUPPORTED_AUTH,
      rtspStatus: 401,
      authScheme: AuthScheme.BASIC,
      realmFingerprint: undefined,
      sdpValid: undefined,
      errorClass: ErrorClass.UNSUPPORTED_AUTH_SCHEME,
      latencyMs: expect.any(Number),
    });
    // Basic (or any non-Digest) challenge: credentials never leave the probe.
    expect(driver.sockets[0]?.writtenText()).not.toContain('Authorization');
    expect(driver.dialCalls).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// budgets and deadlines
// ---------------------------------------------------------------------------

describe('runProbe: budgets and deadlines', () => {
  it('records deadline_exceeded when an attempt read budget expires', async () => {
    const { driver, input } = baseInput({ roundTripTimeoutMs: 40 }, () => {
      /* server accepts the connection and never responds */
    });

    const result = await runProbe(input);

    expect(result.outcome).toBe('inconclusive');
    expect(result.bundle.attempts).toHaveLength(1);
    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.TIMEOUT,
      rtspStatus: undefined,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: undefined,
      errorClass: ErrorClass.DEADLINE_EXCEEDED,
      latencyMs: expect.any(Number),
    });
    expect(driver.dialCalls).toHaveLength(1);
    expect(driver.sockets[0]?.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('truncates the sequence with total_budget_exhausted when the total deadline expires', async () => {
    let tick = 0;
    const { driver } = baseInput();
    const input: ProbeInput = {
      target: TARGET,
      credential: CRED,
      roundTripTimeoutMs: 3000,
      totalTimeoutMs: 150,
      runId: 'run-20261216-001',
      evidenceId: 'ev-test-0001',
      fingerprintKeyId: 'v1',
      fingerprintKey: 'test-hmac-key',
      targetFingerprint: `hmac-sha256:v1:${'cd'.repeat(32)}`,
      collectorVersion: 'rtsp-evidence-0.1.0',
      collectedAt: FIXED_TIME,
      now: () => tick,
      dial: async (host: string, port: number) => {
        tick += 100;
        return await driver.dial(host, port);
      },
    };
    const scripts: Script[] = [rejectDigest, digestFlow(RESPONSE_401_DIGEST)];
    driver.dial = async (connectHost: string) => {
      driver.dialCalls.push(connectHost);
      const socket = new MockSocket();
      driver.sockets.push(socket);
      scripts[driver.sockets.length - 1]?.(socket);
      return socket;
    };

    const result = await runProbe(input);

    // Two attempts completed inside the budget; the negative control could
    // not start before the hard deadline and is recorded as truncated.
    expect(result.outcome).toBe('inconclusive');
    expect(result.bundle.attempts).toHaveLength(3);
    const [anonymous, historical, negative] = result.bundle.attempts.map(
      (a) => attemptShape(a as Attempt),
    );
    expect(anonymous).toMatchObject({ kind: AttemptKind.ANONYMOUS, outcome: AttemptOutcome.REJECTED });
    expect(historical).toMatchObject({
      kind: AttemptKind.HISTORICAL_CREDENTIAL,
      outcome: AttemptOutcome.REJECTED,
    });
    expect(negative).toEqual({
      kind: AttemptKind.NEGATIVE_CONTROL,
      outcome: AttemptOutcome.TIMEOUT,
      rtspStatus: undefined,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: undefined,
      errorClass: ErrorClass.TOTAL_BUDGET_EXHAUSTED,
      latencyMs: undefined,
    });
    expect(driver.dialCalls).toHaveLength(2);
    assertNoSecrets(stringify(result));
  });

  it('writes an absent latency for DNS failures (dialing never started)', async () => {
    const driver = makeDriver();
    const input = baseInput({
      dial: async () => {
        driver.dialCalls.push('dns');
        throw Object.assign(new Error('resolution failed'), { code: 'ENOTFOUND' });
      },
    }).input;

    const result = await runProbe(input);

    expect(result.outcome).toBe('inconclusive');
    expect(result.bundle.attempts).toHaveLength(1);
    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.CONNECTION_ERROR,
      rtspStatus: undefined,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: undefined,
      errorClass: ErrorClass.DNS_FAILURE,
      latencyMs: undefined,
    });
    assertNoSecrets(stringify(result));
  });
});

// ---------------------------------------------------------------------------
// protocol classification
// ---------------------------------------------------------------------------

describe('runProbe: protocol classification', () => {
  it('classifies a malformed response as protocol_error/malformed_rtsp', async () => {
    const { input } = baseInput({}, (socket) => respondToNextWrite(socket, 'HTTP/1.1 200 OK\r\nCSeq: 1\r\n\r\n'));

    const result = await runProbe(input);

    expect(result.outcome).toBe('inconclusive');
    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      rtspStatus: undefined,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: undefined,
      errorClass: ErrorClass.MALFORMED_RTSP,
      latencyMs: expect.any(Number),
    });
  });

  it('classifies conflicting Digest challenges as challenge_mismatch with a realm fingerprint', async () => {
    const conflicting = response('RTSP/1.0 401 Unauthorized', [
      'CSeq: 1',
      'WWW-Authenticate: Digest realm="lab", nonce="n1"',
      'WWW-Authenticate: Digest realm="lab", nonce="n2"',
    ]);
    const { input } = baseInput({}, (socket) => respondToNextWrite(socket, conflicting));

    const result = await runProbe(input);

    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      rtspStatus: 401,
      authScheme: AuthScheme.DIGEST,
      realmFingerprint: realmFingerprint('lab'),
      sdpValid: undefined,
      errorClass: ErrorClass.CHALLENGE_MISMATCH,
      latencyMs: expect.any(Number),
    });
  });

  it('classifies a 200 without parseable SDP as invalid_sdp', async () => {
    const noSdp = response('RTSP/1.0 200 OK', ['CSeq: 1'], 'not an sdp body');
    const { input } = baseInput({}, (socket) => respondToNextWrite(socket, noSdp));

    const result = await runProbe(input);

    const anonymous = result.bundle.attempts[0] as Attempt;
    expect(attemptShape(anonymous)).toEqual({
      kind: AttemptKind.ANONYMOUS,
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      rtspStatus: 200,
      authScheme: undefined,
      realmFingerprint: undefined,
      sdpValid: false,
      errorClass: ErrorClass.INVALID_SDP,
      latencyMs: expect.any(Number),
    });
  });
});

// ---------------------------------------------------------------------------
// negative password generation
// ---------------------------------------------------------------------------

describe('generateNegativePassword', () => {
  it('never equals the historical password and yields fresh values per call', () => {
    const historical = 'hunter2';
    const first = generateNegativePassword(historical);
    const second = generateNegativePassword(historical);
    expect(first).not.toBe(historical);
    expect(second).not.toBe(historical);
    expect(first).not.toBe(second);
    expect(first.length).toBeGreaterThanOrEqual(16);
    expect(first).toMatch(/^[A-Za-z0-9_-]+$/);
  });
});
