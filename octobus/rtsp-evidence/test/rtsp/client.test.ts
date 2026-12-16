import { EventEmitter } from 'node:events';

import { describe, expect, it } from 'vitest';

import {
  performDescribe,
  type DescribeOptions,
  type DescribeTarget,
  type DigestCredential,
  type SocketLike,
} from '../../src/rtsp/client.js';
import { MAX_HEADER_BYTES } from '../../src/rtsp/parser.js';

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

  // test-side helpers ------------------------------------------------------
  send(data: string | Buffer): void {
    this.emitter.emit('data', Buffer.from(data));
  }

  endStream(): void {
    this.emitter.emit('end');
  }

  failWith(code: string, message: string): void {
    this.emitter.emit('error', Object.assign(new Error(message), { code }));
  }

  writtenText(): string {
    return Buffer.concat(this.writes).toString('latin1');
  }

  requestLines(): string[] {
    return this.writtenText()
      .split('\r\n')
      .filter((line) => line.length > 0);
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

const TARGET: DescribeTarget = Object.freeze({
  host: 'cam1.example',
  port: 8554,
  path: '/stream',
});

const CREDENTIAL: DigestCredential = Object.freeze({
  username: 'admin',
  password: 's3cr3t-pw',
});

const SDP_BODY = 'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=test\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n';

function response(
  statusLine: string,
  headers: readonly string[],
  body = '',
): Buffer {
  const raw = Buffer.from(body, 'utf8');
  const head = [statusLine, ...headers, `Content-Length: ${raw.length}`, '', ''].join('\r\n');
  return Buffer.concat([Buffer.from(head, 'latin1'), raw]);
}

const RESPONSE_200 = response('RTSP/1.0 200 OK', ['CSeq: 1', 'Content-Type: application/sdp'], SDP_BODY);

const RESPONSE_401_DIGEST = response('RTSP/1.0 401 Unauthorized', [
  'CSeq: 1',
  'WWW-Authenticate: Digest realm="lab", nonce="abc123", qop="auth"',
]);

const RESPONSE_401_BASIC = response('RTSP/1.0 401 Unauthorized', [
  'CSeq: 1',
  'WWW-Authenticate: Basic realm="camera"',
]);

interface Driver {
  socket: MockSocket;
  dialCalls: number;
  sockets: MockSocket[];
  options: DescribeOptions;
}

function makeDriver(roundTripTimeoutMs = 1000): Driver {
  const driver: Driver = { socket: new MockSocket(), dialCalls: 0, sockets: [], options: { roundTripTimeoutMs } };
  driver.options = {
    roundTripTimeoutMs,
    userAgent: 'test-ua/1.0',
    dial: async () => {
      driver.dialCalls += 1;
      driver.sockets.push(driver.socket);
      return driver.socket;
    },
  };
  return driver;
}

// ---------------------------------------------------------------------------
// single anonymous DESCRIBE
// ---------------------------------------------------------------------------

describe('performDescribe: anonymous round trip', () => {
  it('sends exactly one DESCRIBE request line and returns the parsed response', async () => {
    const driver = makeDriver();
    respondToNextWrite(driver.socket, RESPONSE_200);

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.statusCode).toBe(200);
    expect(outcome.body.toString('utf8')).toBe(SDP_BODY);
    expect(outcome.requestsSent).toBe(1);
    expect(outcome.headers.get('content-length')).toEqual([String(Buffer.byteLength(SDP_BODY))]);
    expect(outcome.latencyMs).toBeGreaterThanOrEqual(0);

    const text = driver.socket.writtenText();
    expect(text).toContain('DESCRIBE rtsp://cam1.example:8554/stream RTSP/1.0\r\n');
    expect(text).toContain('CSeq: 1\r\n');
    expect(text).toContain('User-Agent: test-ua/1.0\r\n');
    expect(text).not.toContain('Authorization');
    expect(driver.dialCalls).toBe(1);
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('returns non-2xx statuses without reconnecting (no redirect following)', async () => {
    const driver = makeDriver();
    respondToNextWrite(
      driver.socket,
      response('RTSP/1.0 302 Found', ['CSeq: 1', 'Location: rtsp://evil.example/stream']),
    );

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.statusCode).toBe(302);
    expect(driver.dialCalls).toBe(1);
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });
});

// ---------------------------------------------------------------------------
// digest flow (challenge + authenticated resend on the same connection)
// ---------------------------------------------------------------------------

describe('performDescribe: digest authentication flow', () => {
  it('resends DESCRIBE with a Digest Authorization on the same connection', async () => {
    const driver = makeDriver();
    let step = 0;
    driver.socket.onWrite = () => {
      const chunk = step === 0 ? RESPONSE_401_DIGEST : RESPONSE_200;
      step += 1;
      setImmediate(() => driver.socket.send(chunk));
    };

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.statusCode).toBe(200);
    expect(outcome.requestsSent).toBe(2);

    expect(driver.dialCalls).toBe(1);
    expect(driver.sockets).toHaveLength(1);

    const text = driver.socket.writtenText();
    const lines = text.split('\r\n').filter((l) => l.startsWith('DESCRIBE '));
    expect(lines).toHaveLength(2);
    expect(text).toContain('CSeq: 1\r\n');
    expect(text).toContain('CSeq: 2\r\n');
    expect(text).toContain('Authorization: Digest username="admin"');
    expect(text).toContain('realm="lab"');
    expect(text).toContain('nonce="abc123"');
    expect(text).toContain('uri="rtsp://cam1.example:8554/stream"');
    expect(text).toContain('qop=auth');
    expect(text).not.toContain(CREDENTIAL.password);
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('never writes a Basic Authorization and returns unsupported_auth for Basic-only', async () => {
    const driver = makeDriver();
    respondToNextWrite(driver.socket, RESPONSE_401_BASIC);

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('unsupported_auth');
    if (outcome.kind !== 'unsupported_auth') return;
    expect(outcome.scheme).toBe('basic');
    expect(outcome.statusCode).toBe(401);
    expect(outcome.requestsSent).toBe(1);

    // The spy socket must never have observed Authorization bytes.
    expect(driver.socket.writtenText()).not.toContain('Authorization');
    expect(driver.socket.requestLines().filter((l) => l.startsWith('DESCRIBE '))).toHaveLength(1);
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('reports challenge_mismatch for conflicting challenges and never resends', async () => {
    const driver = makeDriver();
    respondToNextWrite(
      driver.socket,
      response('RTSP/1.0 401 Unauthorized', [
        'CSeq: 1',
        'WWW-Authenticate: Digest realm="lab", nonce="n1"',
        'WWW-Authenticate: Digest realm="lab", nonce="n2"',
      ]),
    );

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('challenge_mismatch');
    expect(driver.socket.requestLines().filter((l) => l.startsWith('DESCRIBE '))).toHaveLength(1);
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('exposes the consumed Digest challenge realm for evidence fingerprinting', async () => {
    const driver = makeDriver();
    let step = 0;
    driver.socket.onWrite = () => {
      const chunk = step === 0 ? RESPONSE_401_DIGEST : RESPONSE_200;
      step += 1;
      setImmediate(() => driver.socket.send(chunk));
    };

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.challengeRealm).toBe('lab');
  });

  it('omits challengeRealm when no Digest challenge was consumed', async () => {
    const driver = makeDriver();
    respondToNextWrite(driver.socket, RESPONSE_200);

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.challengeRealm).toBeUndefined();
  });

  it('keeps error messages free of credentials when the challenge is malformed', async () => {
    const driver = makeDriver();
    respondToNextWrite(
      driver.socket,
      response('RTSP/1.0 401 Unauthorized', [
        'CSeq: 1',
        'WWW-Authenticate: Digest realm="lab"',
      ]),
    );

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('error');
    const text = JSON.stringify(outcome);
    expect(text).not.toContain(CREDENTIAL.username);
    expect(text).not.toContain(CREDENTIAL.password);
  });
});

// ---------------------------------------------------------------------------
// fragmented reads
// ---------------------------------------------------------------------------

describe('performDescribe: fragmented reads', () => {
  it('accumulates a response split across several delayed fragments', async () => {
    const driver = makeDriver();
    const full = RESPONSE_200;
    const cuts = [10, 31, 52, 77, full.length];
    let offset = 0;
    driver.socket.onWrite = () => {
      for (const cut of cuts) {
        const chunk = full.subarray(offset, cut);
        offset = cut;
        setImmediate(() => driver.socket.send(chunk));
      }
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    expect(outcome.statusCode).toBe(200);
    expect(outcome.body.toString('utf8')).toBe(SDP_BODY);
  });
});

// ---------------------------------------------------------------------------
// error handling and socket teardown
// ---------------------------------------------------------------------------

describe('performDescribe: error handling and socket teardown', () => {
  it('closes the socket when the server resets the connection', async () => {
    const driver = makeDriver();
    driver.socket.onWrite = () => {
      setImmediate(() => driver.socket.failWith('ECONNRESET', 'reset'));
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('connection_reset');
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('closes the socket when the server ends the stream before the response completes', async () => {
    const driver = makeDriver();
    driver.socket.onWrite = () => {
      setImmediate(() => {
        driver.socket.send('RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 100\r\n\r\npartial');
        driver.socket.endStream();
      });
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('malformed_rtsp');
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('closes the socket on a malformed status line', async () => {
    const driver = makeDriver();
    respondToNextWrite(driver.socket, 'HTTP/1.1 200 OK\r\nCSeq: 1\r\n\r\n');

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('malformed_rtsp');
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('closes the socket when the header block exceeds the cap', async () => {
    const driver = makeDriver();
    driver.socket.onWrite = () => {
      setImmediate(() => {
        driver.socket.send('RTSP/1.0 401 Unauthorized\r\nX-Fill: ');
        driver.socket.send(Buffer.alloc(MAX_HEADER_BYTES, 0x61));
      });
    };

    const outcome = await performDescribe(TARGET, CREDENTIAL, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('malformed_rtsp');
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('returns deadline_exceeded and closes the socket when the read budget expires', async () => {
    const driver = makeDriver(50);
    // server never responds

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('deadline_exceeded');
    expect(driver.socket.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('maps a refused connection to connection_refused', async () => {
    const driver = makeDriver();
    driver.options = {
      ...driver.options,
      dial: async () => {
        driver.dialCalls += 1;
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
      },
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('connection_refused');
    expect(outcome.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it('returns deadline_exceeded when the dial itself never completes', async () => {
    const driver = makeDriver(50);
    driver.options = {
      ...driver.options,
      dial: async () => {
        driver.dialCalls += 1;
        return await new Promise<MockSocket>(() => {});
      },
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('error');
    if (outcome.kind !== 'error') return;
    expect(outcome.errorClass).toBe('deadline_exceeded');
  });
});

// ---------------------------------------------------------------------------
// connection hygiene
// ---------------------------------------------------------------------------

describe('performDescribe: connection hygiene', () => {
  it('opens a fresh socket for every attempt and never reuses one', async () => {
    const driver = makeDriver();
    const socketA = new MockSocket();
    const socketB = new MockSocket();
    const sockets = [socketA, socketB];
    let index = 0;
    respondToNextWrite(socketA, RESPONSE_200);
    respondToNextWrite(socketB, RESPONSE_200);
    driver.options = {
      ...driver.options,
      dial: async () => {
        const socket = sockets[index];
        index += 1;
        return socket as MockSocket;
      },
    };

    await performDescribe(TARGET, null, driver.options);
    await performDescribe(TARGET, null, driver.options);

    expect(index).toBe(2);
    expect(socketA).not.toBe(socketB);
    expect(socketA.destroyCalls).toBeGreaterThanOrEqual(1);
    expect(socketB.destroyCalls).toBeGreaterThanOrEqual(1);
  });

  it('only ever emits DESCRIBE request lines', async () => {
    const driver = makeDriver();
    let step = 0;
    driver.socket.onWrite = () => {
      const chunk = step === 0 ? RESPONSE_401_DIGEST : RESPONSE_200;
      step += 1;
      setImmediate(() => driver.socket.send(chunk));
    };

    await performDescribe(TARGET, CREDENTIAL, driver.options);

    const text = driver.socket.writtenText();
    for (const forbidden of ['SETUP', 'PLAY', 'RECORD', 'ANNOUNCE', 'SET_PARAMETER']) {
      expect(text).not.toContain(forbidden);
    }
    const requestLines = driver.socket
      .requestLines()
      .filter((line) => !line.startsWith('CSeq:') && !line.startsWith('User-Agent:') && !line.startsWith('Accept:') && !line.startsWith('Authorization:'));
    expect(requestLines.length).toBe(2);
    for (const line of requestLines) {
      expect(line.startsWith('DESCRIBE ')).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// latency: monotonic clock started before dialing
// ---------------------------------------------------------------------------

describe('performDescribe: latency accounting', () => {
  it('starts the clock before dialing and reports the elapsed monotonic delta', async () => {
    const driver = makeDriver();
    respondToNextWrite(driver.socket, RESPONSE_200);

    const calls: string[] = [];
    let tick = 0;
    driver.options = {
      ...driver.options,
      now: () => {
        calls.push('now');
        tick += 10;
        return tick;
      },
      dial: async () => {
        calls.push('dial');
        return driver.socket;
      },
    };

    const outcome = await performDescribe(TARGET, null, driver.options);

    expect(outcome.kind).toBe('response');
    if (outcome.kind !== 'response') return;
    // The clock started before dialing.
    expect(calls.indexOf('now')).toBeLessThan(calls.indexOf('dial'));
    // latencyMs is the difference between the last and first monotonic readings.
    const firstNow = 10;
    const finalNow = (calls.filter((c) => c === 'now').length) * 10;
    expect(outcome.latencyMs).toBe(finalNow - firstNow);
  });
});
