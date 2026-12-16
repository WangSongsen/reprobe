import { describe, expect, it } from 'vitest';

import {
  DigestParseError,
  decideAuth,
  formatNc,
  generateAuthorization,
  generateCnonce,
  parseDigestChallenge,
} from '../../src/rtsp/digest.js';

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function extractField(header: string, field: string): string {
  const match = new RegExp(`${field}="([^"]*)"`).exec(header);
  if (match === null) throw new Error(`field ${field} not found in ${header}`);
  return match[1] as string;
}

function authorizationFor(
  challengeParams: string,
  password: string,
  overrides: Partial<{ cnonce: string; nc: number; method: string; uri: string }> = {},
): string {
  const challenge = parseDigestChallenge(challengeParams);
  return generateAuthorization({
    username: 'Mufasa',
    password,
    method: overrides.method ?? 'GET',
    uri: overrides.uri ?? '/dir/index.html',
    challenge,
    cnonce: overrides.cnonce,
    nc: overrides.nc,
  });
}

// ---------------------------------------------------------------------------
// RFC vectors: recomputation of the published examples
// ---------------------------------------------------------------------------

describe('RFC Digest vectors', () => {
  it('recomputes the RFC 2617 section 3.5 example (MD5, qop=auth)', () => {
    const header = authorizationFor(
      'realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth"',
      'Circle Of Life',
      { cnonce: '0a4f113b', nc: 1 },
    );
    expect(header.startsWith('Digest ')).toBe(true);
    expect(extractField(header, 'response')).toBe('6629fae49393a05397450978507c4ef1');
    expect(extractField(header, 'username')).toBe('Mufasa');
    expect(extractField(header, 'realm')).toBe('testrealm@host.com');
    expect(header).toContain('qop=auth');
    expect(header).toContain('nc=00000001');
    expect(extractField(header, 'cnonce')).toBe('0a4f113b');
  });

  it('recomputes the RFC 2617 section 3.5 legacy example (MD5, no qop)', () => {
    const header = authorizationFor(
      'realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093"',
      'Circle Of Life',
      {},
    );
    expect(extractField(header, 'response')).toBe('670fd8c2df070c60b045671b8b24ff02');
    expect(header).not.toContain('qop=');
    expect(header).not.toContain('nc=');
    expect(header).not.toContain('cnonce=');
  });

  it('recomputes the RFC 7616 section 3.9.1 example (SHA-256, qop=auth)', () => {
    const header = authorizationFor(
      'realm="http-auth@example.org", ' +
        'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", ' +
        'algorithm=SHA-256, qop="auth"',
      'Circle of Life',
      { cnonce: 'f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ', nc: 1 },
    );
    expect(extractField(header, 'response')).toBe(
      '753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1',
    );
    expect(header).toContain('algorithm=SHA-256');
  });

  it('recomputes the RFC 7616 section 3.9.1 example (MD5, qop=auth)', () => {
    const header = authorizationFor(
      'realm="http-auth@example.org", ' +
        'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", ' +
        'algorithm=MD5, qop="auth"',
      'Circle of Life',
      { cnonce: 'f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ', nc: 1 },
    );
    expect(extractField(header, 'response')).toBe('8ca523f5e9506fed4657c9700eebdbec');
  });

  it('never embeds the password or its fragments in the header', () => {
    const header = authorizationFor(
      'realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth"',
      'Circle Of Life',
      { cnonce: '0a4f113b', nc: 1 },
    );
    expect(header).not.toContain('Circle');
    expect(header).not.toContain('Life');
  });
});

// ---------------------------------------------------------------------------
// challenge parsing
// ---------------------------------------------------------------------------

describe('parseDigestChallenge', () => {
  it('parses a full challenge with all parameters', () => {
    const challenge = parseDigestChallenge(
      'realm="camera", nonce="n1", opaque="op-token", qop="auth,auth-int", algorithm=SHA-256, stale=true',
    );
    expect(challenge).toEqual({
      realm: 'camera',
      nonce: 'n1',
      opaque: 'op-token',
      qop: ['auth', 'auth-int'],
      algorithm: 'SHA-256',
      stale: true,
    });
  });

  it('applies RFC defaults: MD5, no qop, no opaque, stale=false', () => {
    expect(parseDigestChallenge('realm="camera", nonce="n1"')).toEqual({
      realm: 'camera',
      nonce: 'n1',
      opaque: null,
      qop: [],
      algorithm: 'MD5',
      stale: false,
    });
  });

  it('accepts unquoted token values and case-insensitive algorithm tokens', () => {
    const challenge = parseDigestChallenge('realm=cam, nonce=n1, qop=auth, algorithm=md5');
    expect(challenge.realm).toBe('cam');
    expect(challenge.nonce).toBe('n1');
    expect(challenge.qop).toEqual(['auth']);
    expect(challenge.algorithm).toBe('MD5');
  });

  it('accepts MD5-sess and SHA-256-sess algorithms', () => {
    expect(parseDigestChallenge('realm="r", nonce="n", algorithm=MD5-sess').algorithm).toBe(
      'MD5-sess',
    );
    expect(
      parseDigestChallenge('realm="r", nonce="n", algorithm=SHA-256-sess').algorithm,
    ).toBe('SHA-256-sess');
  });

  it('unescapes quoted-string escapes', () => {
    expect(parseDigestChallenge('realm="a\\"b", nonce="n"').realm).toBe('a"b');
  });

  it('accepts charset=UTF-8 and rejects other charsets', () => {
    expect(() => parseDigestChallenge('realm="r", nonce="n", charset=UTF-8')).not.toThrow();
    expect(() => parseDigestChallenge('realm="r", nonce="n", charset=ISO-8859-1')).toThrow(
      DigestParseError,
    );
  });

  it('rejects userhash=true which we do not implement', () => {
    expect(() => parseDigestChallenge('realm="r", nonce="n", userhash=true')).toThrow(
      DigestParseError,
    );
  });

  it.each([
    ['missing realm', 'nonce="n1"'],
    ['missing nonce', 'realm="r"'],
    ['empty realm', 'realm="", nonce="n1"'],
    ['empty nonce', 'realm="r", nonce=""'],
    ['unknown algorithm', 'realm="r", nonce="n", algorithm=FANCY'],
    ['malformed stale flag', 'realm="r", nonce="n", stale=maybe'],
    ['unterminated quoted string', 'realm="r, nonce="n"'],
    ['duplicate realm parameter', 'realm="a", realm="b", nonce="n"'],
  ])('rejects the malformed challenge (%s)', (_label, params) => {
    expect(() => parseDigestChallenge(params)).toThrow(DigestParseError);
  });

  it('keeps error messages free of parameter values', () => {
    let message = '';
    try {
      parseDigestChallenge('realm="super-secret-realm", nonce=""');
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).not.toContain('super-secret-realm');
  });
});

// ---------------------------------------------------------------------------
// cnonce / nc generation
// ---------------------------------------------------------------------------

describe('cnonce and nc generation', () => {
  it('generates a 32-hex-char cryptographically random cnonce', () => {
    expect(generateCnonce()).toMatch(/^[0-9a-f]{32}$/);
  });

  it('never repeats the same cnonce across generations', () => {
    const seen = new Set(Array.from({ length: 32 }, () => generateCnonce()));
    expect(seen.size).toBe(32);
  });

  it('formats nc as 8 zero-padded hex digits', () => {
    expect(formatNc(1)).toBe('00000001');
    expect(formatNc(255)).toBe('000000ff');
    expect(formatNc(256)).toBe('00000100');
  });
});

// ---------------------------------------------------------------------------
// authorization generation details
// ---------------------------------------------------------------------------

describe('generateAuthorization', () => {
  it('produces deterministic output for fixed cnonce and nc', () => {
    const params = 'realm="r", nonce="n", qop="auth"';
    const first = authorizationFor(params, 'pw', { cnonce: 'a'.repeat(32), nc: 2 });
    const second = authorizationFor(params, 'pw', { cnonce: 'a'.repeat(32), nc: 2 });
    expect(first).toBe(second);
    expect(first).toContain('nc=00000002');
  });

  it('supports the SHA-256-sess algorithm variant', () => {
    const header = authorizationFor('realm="r", nonce="n", algorithm=SHA-256-sess, qop="auth"', 'pw', {
      cnonce: 'a'.repeat(32),
      nc: 1,
    });
    expect(header).toContain('algorithm=SHA-256-sess');
    expect(extractField(header, 'response')).toMatch(/^[0-9a-f]{64}$/);
  });

  it('rejects challenges that offer qop but not auth', () => {
    const challenge = parseDigestChallenge('realm="r", nonce="n", qop="auth-int"');
    expect(() =>
      generateAuthorization({
        username: 'u',
        password: 'p',
        method: 'DESCRIBE',
        uri: '/stream',
        challenge,
      }),
    ).toThrow(DigestParseError);
  });

  it.each(['MD5-sess', 'SHA-256-sess'])(
    'rejects a %s challenge without qop (RFC 7616 requires qop=auth for -sess)',
    (algorithm) => {
      const challenge = parseDigestChallenge(`realm="r", nonce="n", algorithm=${algorithm}`);
      expect(() =>
        generateAuthorization({
          username: 'u',
          password: 'p',
          method: 'DESCRIBE',
          uri: '/stream',
          challenge,
          cnonce: 'a'.repeat(32),
        }),
      ).toThrow(DigestParseError);
    },
  );

  it('includes opaque when the challenge carries one', () => {
    const header = authorizationFor('realm="r", nonce="n", opaque="op-1"', 'pw');
    expect(extractField(header, 'opaque')).toBe('op-1');
  });
});

// ---------------------------------------------------------------------------
// decideAuth: Basic-only and conflicting challenge semantics
// ---------------------------------------------------------------------------

describe('decideAuth', () => {
  it('returns unsupported for a Basic-only challenge', () => {
    expect(decideAuth(['Basic realm="camera"'])).toEqual({
      kind: 'unsupported',
      schemes: ['basic'],
    });
  });

  it('returns unsupported for other unknown schemes', () => {
    expect(decideAuth(['Bearer realm="camera"'])).toEqual({
      kind: 'unsupported',
      schemes: ['bearer'],
    });
  });

  it('returns none when no WWW-Authenticate header is present', () => {
    expect(decideAuth([])).toEqual({ kind: 'none' });
  });

  it('prefers Digest when Digest and Basic are both offered', () => {
    const decision = decideAuth(['Basic realm="camera", Digest realm="camera", nonce="n1"']);
    expect(decision.kind).toBe('digest');
  });

  it('accepts duplicate identical Digest challenges with a duplicate marker', () => {
    const decision = decideAuth([
      'Digest realm="camera", nonce="n1", qop="auth"',
      'Digest realm="camera", nonce="n1", qop="auth"',
    ]);
    expect(decision).toMatchObject({ kind: 'digest', duplicateCount: 2 });
  });

  it('rejects conflicting Digest challenges with different nonces', () => {
    const decision = decideAuth([
      'Digest realm="camera", nonce="n1"',
      'Digest realm="camera", nonce="n2"',
    ]);
    expect(decision.kind).toBe('conflict');
  });

  it('rejects conflicting Digest challenges with different realms', () => {
    const decision = decideAuth([
      'Digest realm="camera", nonce="n1"',
      'Digest realm="other", nonce="n1"',
    ]);
    expect(decision.kind).toBe('conflict');
  });

  it('rejects Digest challenges that differ in qop or algorithm', () => {
    expect(
      decideAuth([
        'Digest realm="camera", nonce="n1", qop="auth"',
        'Digest realm="camera", nonce="n1"',
      ]).kind,
    ).toBe('conflict');
    expect(
      decideAuth([
        'Digest realm="camera", nonce="n1", algorithm=MD5',
        'Digest realm="camera", nonce="n1", algorithm=SHA-256',
      ]).kind,
    ).toBe('conflict');
  });

  it('rejects a malformed Digest challenge among the set', () => {
    const decision = decideAuth([
      'Digest realm="camera", nonce="n1"',
      'Digest realm="camera"',
    ]);
    expect(decision.kind).toBe('conflict');
  });
});
