import { describe, expect, it } from 'vitest';

import { DEFAULT_BUDGETS, loadServiceConfig } from '../src/config.js';

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const VALID_CONFIG = Object.freeze({
  allowlist: [{ host: 'rtsp-weak', port: 8554, path: '/stream' }],
});

const VALID_SECRET = Object.freeze({
  credentials: {
    'camera-001': {
      username: 'operator1',
      password: 'hunter2',
      scope_id: 'docker-lab',
      target: { host: 'rtsp-weak', port: 8554, path: '/stream' },
    },
  },
  fingerprint_hmac_key: 'test-hmac-key',
  fingerprint_hmac_key_id: 'v1',
});

const SECRETS = ['operator1', 'hunter2', 'test-hmac-key', 'tok-xyz'];

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function assertNoSecrets(text: string) {
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret);
  }
}

function expectLoadError(
  config: unknown,
  secret: unknown,
  expected: string | RegExp,
) {
  let error: unknown;
  try {
    loadServiceConfig(config, secret);
  } catch (caught) {
    error = caught;
  }
  expect(error).toBeInstanceOf(Error);
  const message = (error as Error).message;
  expect(message).toMatch(expected);
  assertNoSecrets(message);
}

// ---------------------------------------------------------------------------
// happy path
// ---------------------------------------------------------------------------

describe('loadServiceConfig', () => {
  it('parses a valid config and secret with default budgets', () => {
    const cfg = loadServiceConfig(VALID_CONFIG, VALID_SECRET);
    expect(cfg.allowlist).toEqual([
      { host: 'rtsp-weak', port: 8554, path: '/stream' },
    ]);
    expect(cfg.specialHosts.size).toBe(0);
    expect(cfg.budgets).toEqual(DEFAULT_BUDGETS);
    expect(cfg.fingerprintHmacKey).toBe('test-hmac-key');
    expect(cfg.fingerprintHmacKeyId).toBe('v1');
    expect(cfg.credentials.size).toBe(1);
    const cred = cfg.credentials.get('camera-001');
    expect(cred?.scopeId).toBe('docker-lab');
    expect(cred?.target).toEqual({ host: 'rtsp-weak', port: 8554, path: '/stream' });
  });

  it('accepts custom budgets that satisfy the budget arithmetic (6x round-trip <= total)', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.budgets = {
      round_trip_timeout_ms: 2000,
      total_timeout_ms: 12000,
      max_credential_groups: 3,
      max_network_round_trips: 6,
    };
    const cfg = loadServiceConfig(config, VALID_SECRET);
    expect(cfg.budgets).toEqual({
      roundTripTimeoutMs: 2000,
      totalTimeoutMs: 12000,
      maxCredentialGroups: 3,
      maxNetworkRoundTrips: 6,
    });
  });

  it('accepts declared special hosts (docker lab exception)', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.special_hosts = ['rtsp-weak'];
    const cfg = loadServiceConfig(config, VALID_SECRET);
    expect(cfg.specialHosts).toEqual(new Set(['rtsp-weak']));
  });
});

// ---------------------------------------------------------------------------
// strict unknown-field rejection
// ---------------------------------------------------------------------------

describe('strict config validation', () => {
  it('rejects unknown config root fields', () => {
    const config = { ...clone(VALID_CONFIG), extra: true };
    expectLoadError(config, VALID_SECRET, /config\.extra is not a recognized field/);
  });

  it('rejects unknown secret root fields', () => {
    const secret = { ...clone(VALID_SECRET), extra: true };
    expectLoadError(VALID_CONFIG, secret, /secret\.extra is not a recognized field/);
  });

  it('rejects unknown credential record fields without echoing their values', () => {
    const secret = clone(VALID_SECRET) as {
      credentials: Record<string, Record<string, unknown>>;
    };
    secret.credentials['camera-001'].token = 'tok-xyz';
    expectLoadError(
      VALID_CONFIG,
      secret,
      /secret\.credentials\.camera-001\.token is not a recognized field/,
    );
  });

  it('rejects unknown target fields inside credential records', () => {
    const secret = clone(VALID_SECRET) as {
      credentials: Record<string, Record<string, unknown>>;
    };
    (secret.credentials['camera-001'].target as Record<string, unknown>).extra = 1;
    expectLoadError(
      VALID_CONFIG,
      secret,
      /secret\.credentials\.camera-001\.target\.extra is not a recognized field/,
    );
  });

  it('rejects unknown allowlist entry fields', () => {
    const config = clone(VALID_CONFIG) as { allowlist: Record<string, unknown>[] };
    config.allowlist[0].extra = 1;
    expectLoadError(config, VALID_SECRET, /config\.allowlist\[0\]\.extra is not a recognized field/);
  });

  it('rejects unknown budget fields', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.budgets = { round_trip_timeout_ms: 3000, extra: 1 };
    expectLoadError(config, VALID_SECRET, /config\.budgets\.extra is not a recognized field/);
  });
});

// ---------------------------------------------------------------------------
// missing required fields
// ---------------------------------------------------------------------------

describe('missing required fields', () => {
  it('rejects a missing or empty allowlist', () => {
    expectLoadError({}, VALID_SECRET, /config\.allowlist must be a non-empty array/);
    expectLoadError(
      { allowlist: [] },
      VALID_SECRET,
      /config\.allowlist must be a non-empty array/,
    );
  });

  it('rejects missing or empty credentials', () => {
    const secret = clone(VALID_SECRET) as Record<string, unknown>;
    delete secret.credentials;
    expectLoadError(VALID_CONFIG, secret, /secret\.credentials must be an object/);
    expectLoadError(
      VALID_CONFIG,
      { ...clone(VALID_SECRET), credentials: {} },
      /secret\.credentials must contain at least one credential/,
    );
  });

  it('rejects a missing or empty fingerprint HMAC key', () => {
    const secret = clone(VALID_SECRET) as Record<string, unknown>;
    delete secret.fingerprint_hmac_key;
    expectLoadError(VALID_CONFIG, secret, /secret\.fingerprint_hmac_key must be a non-empty string/);
    expectLoadError(
      VALID_CONFIG,
      { ...clone(VALID_SECRET), fingerprint_hmac_key: '' },
      /secret\.fingerprint_hmac_key must be a non-empty string/,
    );
  });

  it('rejects a missing or malformed fingerprint key id', () => {
    const secret = clone(VALID_SECRET) as Record<string, unknown>;
    delete secret.fingerprint_hmac_key_id;
    expectLoadError(VALID_CONFIG, secret, /secret\.fingerprint_hmac_key_id must be a non-empty string/);
    expectLoadError(
      VALID_CONFIG,
      { ...clone(VALID_SECRET), fingerprint_hmac_key_id: 'bad\nid' },
      /secret\.fingerprint_hmac_key_id/,
    );
  });
});

// ---------------------------------------------------------------------------
// field-level validation
// ---------------------------------------------------------------------------

describe('field-level validation', () => {
  it('rejects invalid hosts in the allowlist', () => {
    const config = { allowlist: [{ host: 'http://evil', port: 8554, path: '/stream' }] };
    expectLoadError(config, VALID_SECRET, /config\.allowlist\[0\]\.host/);
  });

  it('rejects invalid paths in the allowlist', () => {
    const config = { allowlist: [{ host: 'rtsp-weak', port: 8554, path: 'nope' }] };
    expectLoadError(config, VALID_SECRET, /config\.allowlist\[0\]\.path/);
  });

  it('rejects out-of-range or non-integer ports', () => {
    for (const port of [0, 65536, 8554.5, '8554']) {
      const config = { allowlist: [{ host: 'rtsp-weak', port, path: '/stream' }] };
      expectLoadError(config, VALID_SECRET, /config\.allowlist\[0\]\.port/);
    }
  });

  it('rejects dangerous or malformed credential refs', () => {
    for (const ref of ['__proto__', 'prototype', 'constructor', 'x'.repeat(65)]) {
      const secret = clone(VALID_SECRET) as {
        credentials: Record<string, unknown>;
      };
      secret.credentials[ref] = clone(secret.credentials['camera-001']);
      delete secret.credentials['camera-001'];
      expectLoadError(VALID_CONFIG, secret, /secret\.credentials/);
    }
  });

  it('rejects malformed credential field values without echoing secret values', () => {
    const secret = clone(VALID_SECRET) as {
      credentials: Record<string, Record<string, unknown>>;
    };
    secret.credentials['camera-001'].password = 12345;
    expectLoadError(
      VALID_CONFIG,
      secret,
      /secret\.credentials\.camera-001\.password must be a non-empty string/,
    );

    const secret2 = clone(VALID_SECRET) as {
      credentials: Record<string, Record<string, unknown>>;
    };
    secret2.credentials['camera-001'].scope_id = '';
    expectLoadError(VALID_CONFIG, secret2, /scope_id must be a non-empty string/);
  });

  it('rejects invalid special_hosts entries', () => {
    const config = { ...clone(VALID_CONFIG), special_hosts: ['http://evil'] };
    expectLoadError(config, VALID_SECRET, /config\.special_hosts\[0\]/);
    const config2 = { ...clone(VALID_CONFIG), special_hosts: 'rtsp-weak' };
    expectLoadError(config2, VALID_SECRET, /config\.special_hosts must be an array/);
  });

  it('rejects IP literals in special_hosts (service names only)', () => {
    for (const host of ['10.0.0.5', '127.0.0.1', '::1', 'fe80::1']) {
      const config = { ...clone(VALID_CONFIG), special_hosts: [host] };
      expectLoadError(config, VALID_SECRET, /config\.special_hosts\[0\]/);
    }
  });
});

// ---------------------------------------------------------------------------
// budget arithmetic (SAF-004)
// ---------------------------------------------------------------------------

describe('budget arithmetic', () => {
  it('rejects budgets whose round-trip deadline exceeds the total deadline', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.budgets = { round_trip_timeout_ms: 3000, total_timeout_ms: 2000 };
    expectLoadError(config, VALID_SECRET, /round_trip_timeout_ms must not exceed total_timeout_ms/);
  });

  it('rejects budgets beyond the SAF-004 hard ceilings (3s round trip / 20s total)', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.budgets = { round_trip_timeout_ms: 3001 };
    expectLoadError(config, VALID_SECRET, /config\.budgets\.round_trip_timeout_ms/);

    const config2 = clone(VALID_CONFIG) as Record<string, unknown>;
    config2.budgets = { total_timeout_ms: 20001 };
    expectLoadError(config2, VALID_SECRET, /config\.budgets\.total_timeout_ms/);
  });

  it('rejects budgets where max round trips times round-trip deadline exceeds total', () => {
    const config = clone(VALID_CONFIG) as Record<string, unknown>;
    config.budgets = { round_trip_timeout_ms: 3000, total_timeout_ms: 17000 };
    // 6 * 3000 = 18000 > 17000 total.
    expectLoadError(config, VALID_SECRET, /must not exceed total_timeout_ms/);
  });

  it('rejects more than 3 credential groups or more than 6 round trips', () => {
    const tooManyGroups = clone(VALID_CONFIG) as Record<string, unknown>;
    tooManyGroups.budgets = { max_credential_groups: 4 };
    expectLoadError(tooManyGroups, VALID_SECRET, /max_credential_groups/);

    const tooManyTrips = clone(VALID_CONFIG) as Record<string, unknown>;
    tooManyTrips.budgets = { max_network_round_trips: 7 };
    expectLoadError(tooManyTrips, VALID_SECRET, /max_network_round_trips/);
  });

  it('rejects zero or non-integer budget values', () => {
    for (const budgets of [
      { round_trip_timeout_ms: 0 },
      { total_timeout_ms: 0 },
      { max_credential_groups: 0 },
      { max_network_round_trips: 0 },
      { round_trip_timeout_ms: 1.5 },
    ]) {
      const config = { ...clone(VALID_CONFIG), budgets };
      expectLoadError(config, VALID_SECRET, /config\.budgets/);
    }
  });
});

// ---------------------------------------------------------------------------
// prototype pollution safety
// ---------------------------------------------------------------------------

describe('prototype pollution safety', () => {
  it('stores credentials in a Map without prototype chain pollution', () => {
    const secret = clone(VALID_SECRET) as {
      credentials: Record<string, unknown>;
    };
    // 'toString' is a valid ref string that would hit Object.prototype on a plain object.
    secret.credentials['toString'] = clone(secret.credentials['camera-001']);
    const cfg = loadServiceConfig(VALID_CONFIG, secret);
    expect(cfg.credentials).toBeInstanceOf(Map);
    expect(cfg.credentials.get('toString')?.scopeId).toBe('docker-lab');
    expect(cfg.credentials.has('hasOwnProperty')).toBe(false);
    expect(cfg.credentials.has('constructor')).toBe(false);
  });

  it('sanitizes ref names when reporting config errors', () => {
    const secret = clone(VALID_SECRET) as {
      credentials: Record<string, unknown>;
    };
    secret.credentials['bad\nref'] = clone(secret.credentials['camera-001']);
    delete secret.credentials['camera-001'];
    let message = '';
    try {
      loadServiceConfig(VALID_CONFIG, secret);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/secret\.credentials/);
    expect(message).not.toContain('\n');
  });
});
