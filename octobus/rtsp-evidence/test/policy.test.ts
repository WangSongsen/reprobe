import { describe, expect, it, vi } from 'vitest';

import {
  authorizeProbe,
  classifyAddress,
  computeCredentialFingerprint,
  computeTargetFingerprint,
  isIpLiteral,
  isValidCredentialRef,
  pinAddress,
  redactSecrets,
  validateHost,
  validatePath,
  type AuthorizeDeps,
  type AuthorizeOutcome,
  type CredentialRecord,
  type PolicyErrorCode,
  type TargetTuple,
} from '../src/policy.js';

// ---------------------------------------------------------------------------
// Test fixtures (dedicated fake secrets, never production values)
// ---------------------------------------------------------------------------

const TARGET: TargetTuple = Object.freeze({ host: 'rtsp-weak', port: 8554, path: '/stream' });
const CRED: CredentialRecord = Object.freeze({
  username: 'operator1',
  password: 'hunter2',
  scopeId: 'docker-lab',
  target: TARGET,
});
const REF = 'camera-001';
const ALLOWLIST: readonly TargetTuple[] = [TARGET];
const KEY = 'test-hmac-key';
const KEY_ID = 'v1';
const SECRETS = ['operator1', 'hunter2', 'test-hmac-key', 'tok-xyz'];

class CountingCredentialMap extends Map<string, CredentialRecord> {
  readonly getCalls: string[] = [];
  override get(key: string): CredentialRecord | undefined {
    this.getCalls.push(key);
    return super.get(key);
  }
}

function makeDeps(options?: { credentials?: CountingCredentialMap; dns?: readonly string[] }) {
  const credentials =
    options?.credentials ?? new CountingCredentialMap([[REF, CRED]]);
  const dns = vi.fn((_host: string) =>
    options?.dns ? [...options.dns] : ['203.0.113.7'],
  );
  const dial = vi.fn();
  const deps: AuthorizeDeps = {
    credentials,
    resolveDns: dns,
    dial,
    fingerprintKey: KEY,
    fingerprintKeyId: KEY_ID,
  };
  return { deps, credentials, dns, dial };
}

function expectDenied(outcome: AuthorizeOutcome, code: PolicyErrorCode) {
  expect(outcome.ok).toBe(false);
  if (outcome.ok) throw new Error('expected denial');
  expect(outcome.code).toBe(code);
  return outcome;
}

function assertNoSecrets(text: string) {
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret);
  }
}

// ---------------------------------------------------------------------------
// credential ref validation
// ---------------------------------------------------------------------------

describe('credential ref validation', async () => {
  it.each(['camera-001', 'cam.era-1', 'a'])(
    'accepts valid ref %s',
    (ref) => {
      expect(isValidCredentialRef(ref)).toBe(true);
    },
  );

  it.each([
    '__proto__',
    'prototype',
    'constructor',
    '-leading-dash',
    '',
    'x'.repeat(65),
    'bad ref!',
  ])('rejects invalid or dangerous ref %s', async (ref) => {
    expect(isValidCredentialRef(ref)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// host / path validation
// ---------------------------------------------------------------------------

describe('host and path validation', async () => {
  it.each(['rtsp-weak', '8.8.8.8', '::1', 'fe80::1', 'cam-1.lab'])(
    'accepts bare hostname or IP literal %s',
    (host) => {
      expect(validateHost(host)).toBe(true);
    },
  );

  it.each([
    '',
    'http://evil.example',
    'user:pass@host',
    '*.corp',
    'a b',
    'host/path',
    'host\ninjected',
    'x'.repeat(254),
  ])('rejects invalid host %s', (host) => {
    expect(validateHost(host)).toBe(false);
  });

  it.each(['/stream', '/'])('accepts valid path %s', (path) => {
    expect(validatePath(path)).toBe(true);
  });

  it.each(['stream', '', '/bad\x00path', '/bad\npath', '/bad\x1fpath'])(
    'rejects invalid path %s',
    (path) => {
      expect(validatePath(path)).toBe(false);
    });
});

describe('IP literal detection', async () => {
  it.each(['8.8.8.8', '127.0.0.1', '::1', 'fe80::1'])(
    'recognizes %s as an IP literal',
    (host) => {
      expect(isIpLiteral(host)).toBe(true);
    },
  );

  it.each(['rtsp-weak', '8.8.8', 'not-an-ip'])(
    'does not recognize %s as an IP literal',
    (host) => {
      expect(isIpLiteral(host)).toBe(false);
    },
  );
});

// ---------------------------------------------------------------------------
// special address classification (SAF-001)
// ---------------------------------------------------------------------------

describe('special address classification', async () => {
  it.each([
    ['127.0.0.1', 'loopback'],
    ['127.8.8.8', 'loopback'],
    ['::1', 'loopback'],
    ['0.0.0.0', 'unspecified'],
    ['::', 'unspecified'],
    ['169.254.169.254', 'cloud_metadata'],
    ['169.254.10.10', 'link_local'],
    ['fe80::1', 'link_local'],
    ['224.0.0.1', 'multicast'],
    ['ff02::1', 'multicast'],
    ['10.1.2.3', 'private'],
    ['172.16.0.1', 'private'],
    ['172.31.255.255', 'private'],
    ['192.168.1.1', 'private'],
    ['fd12::1', 'private'],
    // IPv4-mapped (::ffff:0:0/96): dotted-quad and hex spellings, plus the
    // fully expanded form.
    ['::ffff:127.0.0.1', 'loopback'],
    ['::ffff:7f00:1', 'loopback'],
    ['0:0:0:0:0:ffff:7f00:1', 'loopback'],
    ['::ffff:a00:5', 'private'],
    ['::ffff:169.254.169.254', 'cloud_metadata'],
    ['::ffff:808:808', 'public'],
    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052): classify the
    // embedded IPv4 so a rebinding answer cannot smuggle a special
    // address through a NAT64 translator.
    ['64:ff9b::7f00:1', 'loopback'],
    ['64:ff9b::a00:5', 'private'],
    ['8.8.8.8', 'public'],
    ['2606:4700::1111', 'public'],
    ['not-an-ip', 'invalid'],
  ])('classifies %s as %s', (ip, expected) => {
    expect(classifyAddress(ip)).toBe(expected);
  });
});

// ---------------------------------------------------------------------------
// DNS pinning / rebinding defense (SAF-001)
// ---------------------------------------------------------------------------

describe('DNS pinning and rebinding defense', async () => {
  it('pins the first resolved address when all addresses are authorized', async () => {
    const result = pinAddress(['203.0.113.7', '203.0.113.8'], 'rtsp-weak', new Set());
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error('expected pin');
    expect(result.pinnedIp).toBe('203.0.113.7');
  });

  it('denies loopback resolved addresses', async () => {
    const result = pinAddress(['127.0.0.1'], 'rtsp-weak', new Set());
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
    expect(result.message).not.toContain('127.0.0.1');
  });

  it('denies cloud metadata addresses even in a multi-address result (rebinding defense)', async () => {
    // A rebinding-style answer: first address public, second special.
    // All results are validated; a single special address invalidates the whole resolution.
    const result = pinAddress(
      ['203.0.113.7', '169.254.169.254'],
      'rtsp-weak',
      new Set(),
    );
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
    expect(result.message).not.toContain('169.254.169.254');
  });

  it('denies private addresses unless the host is explicitly excepted (docker lab)', async () => {
    const denied = pinAddress(['10.0.0.5'], 'rtsp-weak', new Set());
    expect(denied.ok).toBe(false);

    const allowed = pinAddress(['10.0.0.5'], 'rtsp-weak', new Set(['rtsp-weak']));
    expect(allowed.ok).toBe(true);
    if (!allowed.ok) throw new Error('expected pin');
    expect(allowed.pinnedIp).toBe('10.0.0.5');
  });

  it('denies IPv4-mapped loopback addresses without echoing them', async () => {
    const result = pinAddress(['::ffff:7f00:1'], 'rtsp-weak', new Set());
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
    expect(result.message).not.toContain('7f00');
    expect(result.message).not.toContain('::ffff');
  });

  it('denies NAT64-translated loopback addresses (64:ff9b::/96)', async () => {
    const result = pinAddress(['64:ff9b::7f00:1'], 'rtsp-weak', new Set());
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
  });

  it('denies rebinding answers mixing public and IPv4-mapped special addresses', async () => {
    const result = pinAddress(
      ['203.0.113.7', '::ffff:169.254.169.254'],
      'rtsp-weak',
      new Set(),
    );
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
  });

  it('does not apply the special host exception to IP literal hosts', async () => {
    // special_hosts is a service-name exception (design 9.1/SAF-001):
    // even if a set somehow contains an IP literal, it must never
    // authorize one.
    const result = pinAddress(['10.0.0.5'], '10.0.0.5', new Set(['10.0.0.5']));
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
  });

  it('denies empty resolution results', async () => {
    const result = pinAddress([], 'rtsp-weak', new Set());
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected denial');
    expect(result.code).toBe('ADDRESS_DENIED');
  });
});

// ---------------------------------------------------------------------------
// HMAC fingerprints (key injected at runtime, never hardcoded)
// ---------------------------------------------------------------------------

describe('HMAC fingerprints', async () => {
  const FINGERPRINT_FORMAT = /^hmac-sha256:v1:[0-9a-f]{64}$/;

  it('computes a deterministic target fingerprint with key id prefix', async () => {
    const a = computeTargetFingerprint(TARGET, KEY, KEY_ID);
    const b = computeTargetFingerprint(TARGET, KEY, KEY_ID);
    expect(a).toBe(b);
    expect(a).toMatch(FINGERPRINT_FORMAT);
  });

  it('produces different fingerprints for different keys and different targets', async () => {
    const base = computeTargetFingerprint(TARGET, KEY, KEY_ID);
    expect(computeTargetFingerprint(TARGET, 'other-key', KEY_ID)).not.toBe(base);
    expect(
      computeTargetFingerprint({ ...TARGET, path: '/other' }, KEY, KEY_ID),
    ).not.toBe(base);
    expect(
      computeTargetFingerprint({ ...TARGET, port: 8555 }, KEY, KEY_ID),
    ).not.toBe(base);
  });

  it('computes a credential fingerprint that excludes secret values', async () => {
    const a = computeCredentialFingerprint(REF, CRED, KEY, KEY_ID);
    const sameUsernameDifferentPassword = computeCredentialFingerprint(
      REF,
      { ...CRED, password: 'another-password' },
      KEY,
      KEY_ID,
    );
    const differentUsername = computeCredentialFingerprint(
      REF,
      { ...CRED, username: 'otheruser' },
      KEY,
      KEY_ID,
    );
    const differentScope = computeCredentialFingerprint(
      REF,
      { ...CRED, scopeId: 'other-scope' },
      KEY,
      KEY_ID,
    );
    expect(a).toMatch(FINGERPRINT_FORMAT);
    // Username/password are secrets: changing them must not change identity.
    expect(sameUsernameDifferentPassword).toBe(a);
    expect(differentUsername).toBe(a);
    // Scope/target binding is part of identity.
    expect(differentScope).not.toBe(a);
  });

  it('never embeds the raw secret values in the fingerprint output', async () => {
    const target = computeTargetFingerprint(TARGET, KEY, KEY_ID);
    const credential = computeCredentialFingerprint(REF, CRED, KEY, KEY_ID);
    assertNoSecrets(target);
    assertNoSecrets(credential);
  });
});

// ---------------------------------------------------------------------------
// redaction boundary
// ---------------------------------------------------------------------------

describe('redaction', async () => {
  it('replaces every secret occurrence with a fixed marker', async () => {
    const text = 'user operator1 password hunter2 token tok-xyz';
    const redacted = redactSecrets(text, ['operator1', 'hunter2', 'tok-xyz']);
    expect(redacted).toBe('user [REDACTED] password [REDACTED] token [REDACTED]');
    assertNoSecrets(redacted);
  });

  it('replaces longest secrets first to avoid partial leakage', async () => {
    const redacted = redactSecrets('hunter22', ['hunter', 'hunter2']);
    expect(redacted).toBe('[REDACTED]2');
  });

  it('ignores empty secrets', async () => {
    expect(redactSecrets('unchanged', [''])).toBe('unchanged');
  });
});

// ---------------------------------------------------------------------------
// authorizeProbe orchestration: rejection paths with zero target requests
// ---------------------------------------------------------------------------

describe('authorizeProbe rejection paths (zero target requests)', async () => {
  it('denies an invalid credential ref before any lookup, DNS or dial', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', 'bad ref!', ALLOWLIST, new Set(), deps),
      'CREDENTIAL_REF_INVALID',
    );
    expect(dial).not.toHaveBeenCalled();
    expect(dns).not.toHaveBeenCalled();
    expect(credentials.getCalls).toHaveLength(0);
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies dangerous reserved refs before any lookup, DNS or dial', async () => {
    for (const ref of ['__proto__', 'constructor', 'prototype']) {
      const { deps, credentials, dns, dial } = makeDeps();
      const outcome = expectDenied(
        await authorizeProbe(TARGET, 'docker-lab', ref, ALLOWLIST, new Set(), deps),
        'CREDENTIAL_REF_INVALID',
      );
      expect(dial).not.toHaveBeenCalled();
      expect(dns).not.toHaveBeenCalled();
      expect(credentials.getCalls).toHaveLength(0);
      assertNoSecrets(JSON.stringify(outcome));
    }
  });

  it.each(['bad\nref', 'bad\rref', 'bad\x00ref', 'bad\x1fref'])(
    'strips control characters from the invalid-ref denial message (%s)',
    async (ref) => {
      const { deps, credentials, dns, dial } = makeDeps();
      const outcome = expectDenied(
        await authorizeProbe(TARGET, 'docker-lab', ref, ALLOWLIST, new Set(), deps),
        'CREDENTIAL_REF_INVALID',
      );
      expect(outcome.message).not.toMatch(/[\u0000-\u001f\u007f]/);
      expect(dial).not.toHaveBeenCalled();
      expect(dns).not.toHaveBeenCalled();
      expect(credentials.getCalls).toHaveLength(0);
    },
  );

  it('denies an unknown ref without echoing the available ref list', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', 'ghost-001', ALLOWLIST, new Set(), deps),
      'CREDENTIAL_NOT_FOUND',
    );
    expect(credentials.getCalls).toEqual(['ghost-001']);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
    // Available refs must not be leaked.
    expect(outcome.message).not.toContain('camera-001');
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('resolves refs through Map semantics without prototype chain hits', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const outcome = await authorizeProbe(
      TARGET,
      'docker-lab',
      'toString',
      ALLOWLIST,
      new Set(),
      deps,
    );
    // 'toString' is a valid ref string but not a stored credential:
    // Map.get must not hit Object.prototype.
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.code).toBe('CREDENTIAL_NOT_FOUND');
    expect(credentials.getCalls).toEqual(['toString']);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
  });

  it.each([
    { name: 'scope', target: TARGET, scopeId: 'other-scope' },
    { name: 'host', target: { ...TARGET, host: 'rtsp-other' }, scopeId: 'docker-lab' },
    { name: 'port', target: { ...TARGET, port: 8555 }, scopeId: 'docker-lab' },
    { name: 'path', target: { ...TARGET, path: '/other' }, scopeId: 'docker-lab' },
  ])(
    'denies credential-target binding mismatch on $name with zero target ops (SAF-002)',
    async ({ target, scopeId }) => {
      const { deps, credentials, dns, dial } = makeDeps();
      const outcome = expectDenied(
        await authorizeProbe(target, scopeId, REF, ALLOWLIST, new Set(), deps),
        'CREDENTIAL_TARGET_MISMATCH',
      );
      expect(credentials.getCalls).toEqual([REF]);
      expect(dns).not.toHaveBeenCalled();
      expect(dial).not.toHaveBeenCalled();
      expect(outcome.targetFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
      assertNoSecrets(JSON.stringify(outcome));
    },
  );

  it('denies an invalid host before any DNS or dial', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const target = { ...TARGET, host: 'user:pass@host' };
    const outcome = expectDenied(
      await authorizeProbe(target, 'docker-lab', REF, [target], new Set(), deps),
      'HOST_INVALID',
    );
    expect(credentials.getCalls).toHaveLength(0);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies an invalid path before any DNS or dial', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const target = { ...TARGET, path: 'no-leading-slash' };
    const outcome = expectDenied(
      await authorizeProbe(target, 'docker-lab', REF, [target], new Set(), deps),
      'PATH_INVALID',
    );
    expect(credentials.getCalls).toHaveLength(0);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies a target not in the allowlist before any DNS or dial (SAF-001)', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', REF, [], new Set(), deps),
      'ALLOWLIST_DENIED',
    );
    expect(credentials.getCalls).toEqual([REF]);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
    expect(outcome.targetFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies when the single DNS resolution yields a special address', async () => {
    const { deps, dns, dial } = makeDeps({ dns: ['127.0.0.1'] });
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', REF, ALLOWLIST, new Set(), deps),
      'ADDRESS_DENIED',
    );
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dial).not.toHaveBeenCalled();
    expect(outcome.targetFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies rebinding-style resolutions that mix public and special addresses', async () => {
    const { deps, dns, dial } = makeDeps({
      dns: ['203.0.113.7', '169.254.169.254'],
    });
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', REF, ALLOWLIST, new Set(), deps),
      'ADDRESS_DENIED',
    );
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies IPv4-mapped special DNS answers with zero dials', async () => {
    // A rebinding-style AAAA answer in IPv4-mapped spelling: the kernel
    // dials the embedded IPv4 via v4-mapped semantics.
    const { deps, dns, dial } = makeDeps({ dns: ['::ffff:7f00:1'] });
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', REF, ALLOWLIST, new Set(), deps),
      'ADDRESS_DENIED',
    );
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(outcome));
  });

  it('denies private resolved addresses without a declared host exception', async () => {
    const { deps, dns, dial } = makeDeps({ dns: ['10.0.0.5'] });
    const outcome = expectDenied(
      await authorizeProbe(TARGET, 'docker-lab', REF, ALLOWLIST, new Set(), deps),
      'ADDRESS_DENIED',
    );
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dial).not.toHaveBeenCalled();
  });

  it('handles IP literal targets without any DNS resolution', async () => {
    // Loopback literal: denied with zero DNS and zero dial.
    const loopbackTarget = { host: '127.0.0.1', port: 8554, path: '/stream' };
    const loopbackCred = {
      ...CRED,
      target: loopbackTarget,
    };
    const loopback = makeDeps({
      credentials: new CountingCredentialMap([[REF, loopbackCred]]),
    });
    const denied = expectDenied(
      await authorizeProbe(
        loopbackTarget,
        'docker-lab',
        REF,
        [loopbackTarget],
        new Set(),
        loopback.deps,
      ),
      'ADDRESS_DENIED',
    );
    expect(loopback.dns).not.toHaveBeenCalled();
    expect(loopback.dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(denied));
  });
});

// ---------------------------------------------------------------------------
// authorizeProbe success path
// ---------------------------------------------------------------------------

describe('authorizeProbe success path', async () => {
  it('authorizes a fully bound target and dials the pinned IP exactly once', async () => {
    const { deps, credentials, dns, dial } = makeDeps();
    const outcome = await authorizeProbe(TARGET, 'docker-lab', REF, ALLOWLIST, new Set(), deps);
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) throw new Error('expected success');
    expect(outcome.credential).toBe(CRED);
    expect(outcome.pinnedIp).toBe('203.0.113.7');
    expect(outcome.targetFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
    expect(outcome.credentialFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
    expect(credentials.getCalls).toEqual([REF]);
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dns).toHaveBeenCalledWith('rtsp-weak');
    expect(dial).toHaveBeenCalledTimes(1);
    expect(dial).toHaveBeenCalledWith('203.0.113.7', 'rtsp-weak', 8554, '/stream');
    // The success outcome hands the credential to the probe layer in memory
    // (required for Digest auth); the redaction boundary covers logs, errors
    // and artifacts. Fingerprints, not secret values, are what gets recorded.
    expect(JSON.stringify(outcome)).toContain('hmac-sha256:v1:');
  });

  it('resolves the hostname exactly once and connects the pinned IP for docker lab private nets', async () => {
    const { deps, dns, dial } = makeDeps({ dns: ['10.0.0.5'] });
    const outcome = await authorizeProbe(
      TARGET,
      'docker-lab',
      REF,
      ALLOWLIST,
      new Set(['rtsp-weak']),
      deps,
    );
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) throw new Error('expected success');
    expect(outcome.pinnedIp).toBe('10.0.0.5');
    expect(dns).toHaveBeenCalledTimes(1);
    expect(dial).toHaveBeenCalledTimes(1);
    expect(dial).toHaveBeenCalledWith('10.0.0.5', 'rtsp-weak', 8554, '/stream');
  });

  it('dials IP literal targets directly with the literal as the pinned IP', async () => {
    const target = { host: '8.8.8.8', port: 8554, path: '/stream' };
    const cred = { ...CRED, target };
    const { deps, dns, dial } = makeDeps({
      credentials: new CountingCredentialMap([[REF, cred]]),
    });
    const outcome = await authorizeProbe(target, 'docker-lab', REF, [target], new Set(), deps);
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) throw new Error('expected success');
    expect(outcome.pinnedIp).toBe('8.8.8.8');
    expect(dns).not.toHaveBeenCalled();
    expect(dial).toHaveBeenCalledTimes(1);
    expect(dial).toHaveBeenCalledWith('8.8.8.8', '8.8.8.8', 8554, '/stream');
  });
});
