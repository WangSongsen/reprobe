import { describe, expect, it } from 'vitest';

import {
  MAX_BODY_BYTES,
  MAX_HEADER_BYTES,
  ResponseAccumulator,
  RtspParseError,
  parseStatusLine,
  parseWwwAuthenticate,
} from '../../src/rtsp/parser.js';

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

function okResponse(body: string): Buffer {
  const raw = Buffer.from(body, 'utf8');
  const head =
    'RTSP/1.0 200 OK\r\n' +
    'CSeq: 1\r\n' +
    'Server: FakeCam/1.0\r\n' +
    `Content-Length: ${raw.length}\r\n` +
    '\r\n';
  return Buffer.concat([Buffer.from(head, 'latin1'), raw]);
}

const OK_BODY = 'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=test\r\nm=video 0 RTP/AVP 96\r\n';

// ---------------------------------------------------------------------------
// parseStatusLine
// ---------------------------------------------------------------------------

describe('parseStatusLine', () => {
  it('parses a well-formed status line', () => {
    expect(parseStatusLine('RTSP/1.0 200 OK')).toEqual({
      version: 'RTSP/1.0',
      statusCode: 200,
      reasonPhrase: 'OK',
    });
  });

  it('tolerates a trailing CR and an empty reason phrase', () => {
    expect(parseStatusLine('RTSP/1.0 200\r\n')).toEqual({
      version: 'RTSP/1.0',
      statusCode: 200,
      reasonPhrase: '',
    });
  });

  it('keeps a multi-word reason phrase', () => {
    expect(parseStatusLine('RTSP/1.0 401 Unauthorized Access')).toEqual({
      version: 'RTSP/1.0',
      statusCode: 401,
      reasonPhrase: 'Unauthorized Access',
    });
  });

  it.each([
    'HTTP/1.1 200 OK',
    'RTSP/1.1 200 OK',
    'RTSP/2.0 200 OK',
    'RTSP/1.0 20 OK',
    'RTSP/1.0 2000 OK',
    'RTSP/1.0 OK',
    'RTSP/1.0',
    'garbage',
    '',
  ])('rejects the malformed status line %j', (line) => {
    expect(() => parseStatusLine(line)).toThrow(RtspParseError);
  });

  it('rejects status lines containing control characters', () => {
    expect(() => parseStatusLine('RTSP/1.0 200 OK\r\nDESCRIBE rtsp://x')).toThrow(
      RtspParseError,
    );
  });
});

// ---------------------------------------------------------------------------
// ResponseAccumulator: chunked accumulation
// ---------------------------------------------------------------------------

describe('ResponseAccumulator', () => {
  it('parses a full response delivered in a single chunk', () => {
    const acc = new ResponseAccumulator();
    acc.push(okResponse(OK_BODY));
    expect(acc.isComplete).toBe(true);
    const response = acc.response();
    expect(response.statusLine.statusCode).toBe(200);
    expect(response.headers.get('cseq')).toEqual(['1']);
    expect(response.headers.get('server')).toEqual(['FakeCam/1.0']);
    expect(response.body.toString('utf8')).toBe(OK_BODY);
  });

  it('accumulates a response delivered one byte at a time', () => {
    const acc = new ResponseAccumulator();
    const full = okResponse(OK_BODY);
    for (let i = 0; i < full.length; i += 1) {
      acc.push(full.subarray(i, i + 1));
      if (i < full.length - 1) expect(acc.isComplete).toBe(false);
    }
    expect(acc.isComplete).toBe(true);
    expect(acc.response().body.toString('utf8')).toBe(OK_BODY);
  });

  it('accumulates a response delivered in a few uneven fragments', () => {
    const acc = new ResponseAccumulator();
    const full = okResponse(OK_BODY);
    const cuts = [7, 20, 33, 41, 60, full.length];
    let offset = 0;
    for (const cut of cuts) {
      acc.push(full.subarray(offset, cut));
      offset = cut;
    }
    expect(acc.isComplete).toBe(true);
    expect(acc.response().body.toString('utf8')).toBe(OK_BODY);
  });

  it('treats a missing Content-Length as an empty body', () => {
    const acc = new ResponseAccumulator();
    acc.push(Buffer.from('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm="x"\r\n\r\n'));
    expect(acc.isComplete).toBe(true);
    expect(acc.response().body.length).toBe(0);
  });

  it('collects duplicate header names into arrays preserving order', () => {
    const acc = new ResponseAccumulator();
    acc.push(
      Buffer.from(
        'RTSP/1.0 401 Unauthorized\r\n' +
          'WWW-Authenticate: Basic realm="x"\r\n' +
          'WWW-Authenticate: Digest realm="x", nonce="n"\r\n' +
          'Content-Length: 0\r\n\r\n',
      ),
    );
    const headers = acc.response().headers;
    expect(headers.get('www-authenticate')).toHaveLength(2);
    expect(headers.get('www-authenticate')?.[0]).toBe('Basic realm="x"');
    expect(headers.get('www-authenticate')?.[1]).toBe('Digest realm="x", nonce="n"');
  });

  it('rejects a header block whose size exceeds the cap before the terminator', () => {
    const acc = new ResponseAccumulator();
    const oversized = Buffer.concat([
      Buffer.from('RTSP/1.0 401 Unauthorized\r\nX-Fill: '),
      Buffer.alloc(MAX_HEADER_BYTES, 0x61),
    ]);
    expect(() => acc.push(oversized)).toThrow(RtspParseError);
  });

  it('rejects a header block that crosses the cap when the terminator arrives in a later chunk', () => {
    const acc = new ResponseAccumulator();
    // First chunk stays under the cap and carries no terminator, so it is
    // buffered; the second chunk pushes the header region past the cap and
    // delivers the CRLFCRLF terminator in the same push.
    const head = Buffer.concat([
      Buffer.from('RTSP/1.0 401 Unauthorized\r\nX-Fill: '),
      Buffer.alloc(MAX_HEADER_BYTES * 2, 0x61),
      Buffer.from('\r\n\r\n'),
    ]);
    const splitAt = Math.floor(MAX_HEADER_BYTES * 0.75);
    acc.push(head.subarray(0, splitAt));
    expect(acc.isComplete).toBe(false);
    let caught: unknown;
    try {
      acc.push(head.subarray(splitAt));
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(RtspParseError);
    expect((caught as RtspParseError).code).toBe('HEADER_TOO_LARGE');
  });

  it('rejects a header value containing an isolated carriage return', () => {
    const acc = new ResponseAccumulator();
    expect(() =>
      acc.push(
        Buffer.from(
          'RTSP/1.0 200 OK\r\nX-Test: benign\rvalue\r\nContent-Length: 0\r\n\r\n',
          'latin1',
        ),
      ),
    ).toThrow(RtspParseError);
  });

  it('rejects responses with more headers than the count cap', () => {
    const acc = new ResponseAccumulator();
    const lines = ['RTSP/1.0 200 OK'];
    for (let i = 0; i < 300; i += 1) lines.push(`X-H${i}: v`);
    lines.push('', '');
    expect(() => acc.push(Buffer.from(lines.join('\r\n')))).toThrow(RtspParseError);
  });

  it('rejects a declared Content-Length beyond the body cap', () => {
    const acc = new ResponseAccumulator();
    expect(() =>
      acc.push(Buffer.from(`RTSP/1.0 200 OK\r\nContent-Length: ${MAX_BODY_BYTES + 1}\r\n\r\n`)),
    ).toThrow(RtspParseError);
  });

  it('rejects a malformed status line inside the accumulator', () => {
    const acc = new ResponseAccumulator();
    expect(() => acc.push(Buffer.from('HTTP/1.1 200 OK\r\nCSeq: 1\r\n\r\n'))).toThrow(
      RtspParseError,
    );
  });

  it('throws when response() is called before completion', () => {
    const acc = new ResponseAccumulator();
    acc.push(Buffer.from('RTSP/1.0 200 OK\r\n'));
    expect(() => acc.response()).toThrow(RtspParseError);
  });

  it('ignores bytes pushed after completion', () => {
    const acc = new ResponseAccumulator();
    acc.push(okResponse(OK_BODY));
    acc.push(Buffer.from('trailing garbage'));
    expect(acc.isComplete).toBe(true);
    expect(acc.response().body.toString('utf8')).toBe(OK_BODY);
  });

  it('propagates the error code for cap violations without echoing payload', () => {
    const acc = new ResponseAccumulator();
    let caught: unknown;
    try {
      acc.push(Buffer.concat([Buffer.from('RTSP/1.0 200 OK\r\nX: '), Buffer.alloc(MAX_HEADER_BYTES)]));
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(RtspParseError);
    const message = (caught as RtspParseError).message;
    expect(message).not.toContain('aaaa');
  });
});

// ---------------------------------------------------------------------------
// parseWwwAuthenticate: challenge extraction
// ---------------------------------------------------------------------------

describe('parseWwwAuthenticate', () => {
  it('extracts a single Digest challenge and normalizes the scheme', () => {
    expect(parseWwwAuthenticate(['Digest realm="cam", nonce="n1", qop="auth"'])).toEqual([
      { scheme: 'digest', params: 'realm="cam", nonce="n1", qop="auth"' },
    ]);
  });

  it('normalizes scheme case', () => {
    expect(parseWwwAuthenticate(['DIGEST realm="cam", nonce="n1"'])[0]?.scheme).toBe('digest');
    expect(parseWwwAuthenticate(['Basic realm="cam"'])[0]?.scheme).toBe('basic');
  });

  it('extracts challenges from multiple headers', () => {
    const entries = parseWwwAuthenticate([
      'Basic realm="cam"',
      'Digest realm="cam", nonce="n1"',
    ]);
    expect(entries.map((e) => e.scheme)).toEqual(['basic', 'digest']);
  });

  it('splits comma-separated challenges in one header but keeps quoted commas', () => {
    const entries = parseWwwAuthenticate([
      'Basic realm="a", Digest realm="a,b", nonce="n1"',
    ]);
    expect(entries).toEqual([
      { scheme: 'basic', params: 'realm="a"' },
      { scheme: 'digest', params: 'realm="a,b", nonce="n1"' },
    ]);
  });

  it('rejects values without a scheme', () => {
    expect(() => parseWwwAuthenticate(['realm="cam"'])).toThrow(RtspParseError);
    expect(() => parseWwwAuthenticate([''])).toThrow(RtspParseError);
  });
});
