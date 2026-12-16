import {
  displayRef,
  isIpLiteral,
  isValidCredentialRef,
  validateHost,
  validatePath,
  type CredentialRecord,
  type TargetTuple,
} from './policy.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface Budgets {
  readonly roundTripTimeoutMs: number;
  readonly totalTimeoutMs: number;
  readonly maxCredentialGroups: number;
  readonly maxNetworkRoundTrips: number;
}

export interface ServiceConfig {
  readonly allowlist: readonly TargetTuple[];
  readonly specialHosts: ReadonlySet<string>;
  readonly budgets: Budgets;
  readonly credentials: ReadonlyMap<string, CredentialRecord>;
  readonly fingerprintHmacKey: string;
  readonly fingerprintHmacKeyId: string;
}

export const DEFAULT_BUDGETS: Budgets = Object.freeze({
  roundTripTimeoutMs: 3000,
  totalTimeoutMs: 20000,
  maxCredentialGroups: 3,
  maxNetworkRoundTrips: 6,
});

// SAF-004 hard ceilings: the protocol design fixes these maxima
// (at most 3 credential groups, 6 Digest round trips, 3s per round trip
// and a 20s total hard deadline).
const MAX_CREDENTIAL_GROUPS = 3;
const MAX_NETWORK_ROUND_TRIPS = 6;
const MAX_ROUND_TRIP_TIMEOUT_MS = 3000;
const MAX_TOTAL_TIMEOUT_MS = 20000;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const MAX_KEY_ID_LENGTH = 64;

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function fail(path: string, problem: string): never {
  throw new Error(`invalid service config: ${path} ${problem}`);
}

function asRecord(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail(path, 'must be an object');
  }
  return value as Record<string, unknown>;
}

function rejectUnknownKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      fail(`${path}.${key}`, 'is not a recognized field');
    }
  }
}

function requireNonEmptyString(
  record: Record<string, unknown>,
  key: string,
  path: string,
): string {
  const value = record[key];
  if (typeof value !== 'string' || value.length === 0) {
    fail(`${path}.${key}`, 'must be a non-empty string');
  }
  return value;
}

function requireIntegerInRange(
  value: unknown,
  min: number,
  max: number,
  path: string,
): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    fail(path, `must be an integer between ${min} and ${max}`);
  }
  return value;
}

function parsePort(value: unknown, path: string): number {
  return requireIntegerInRange(value, 1, 65535, path);
}

function parseTarget(value: unknown, path: string): TargetTuple {
  const record = asRecord(value, path);
  rejectUnknownKeys(record, TARGET_KEYS, path);
  const host = requireNonEmptyString(record, 'host', path);
  if (!validateHost(host)) {
    fail(`${path}.host`, 'must be a bare hostname or IP literal');
  }
  const port = parsePort(record.port, `${path}.port`);
  const targetPath = requireNonEmptyString(record, 'path', path);
  if (!validatePath(targetPath)) {
    fail(`${path}.path`, 'must start with "/" and contain no control characters');
  }
  return Object.freeze({ host, port, path: targetPath });
}

// ---------------------------------------------------------------------------
// Field whitelists (strict: every level rejects unknown fields)
// ---------------------------------------------------------------------------

const CONFIG_KEYS: ReadonlySet<string> = new Set(['allowlist', 'special_hosts', 'budgets']);
const SECRET_KEYS: ReadonlySet<string> = new Set([
  'credentials',
  'fingerprint_hmac_key',
  'fingerprint_hmac_key_id',
]);
const CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  'username',
  'password',
  'scope_id',
  'target',
]);
const TARGET_KEYS: ReadonlySet<string> = new Set(['host', 'port', 'path']);
const BUDGET_KEYS: ReadonlySet<string> = new Set([
  'round_trip_timeout_ms',
  'total_timeout_ms',
  'max_credential_groups',
  'max_network_round_trips',
]);

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

function parseAllowlist(value: unknown): readonly TargetTuple[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail('config.allowlist', 'must be a non-empty array');
  }
  return value.map((entry, index) => parseTarget(entry, `config.allowlist[${index}]`));
}

function parseSpecialHosts(value: unknown): ReadonlySet<string> {
  if (value === undefined) return new Set();
  if (!Array.isArray(value)) {
    fail('config.special_hosts', 'must be an array');
  }
  const hosts = new Set<string>();
  value.forEach((entry, index) => {
    if (typeof entry !== 'string' || !validateHost(entry)) {
      fail(`config.special_hosts[${index}]`, 'must be a hostname');
    }
    // SAF-001/design 9.1: the docker lab exception is for internal service
    // names only, never IP literals.
    if (isIpLiteral(entry)) {
      fail(`config.special_hosts[${index}]`, 'must be a hostname (service name), not an IP literal');
    }
    hosts.add(entry);
  });
  return hosts;
}

function parseBudgets(value: unknown): Budgets {
  if (value === undefined) return DEFAULT_BUDGETS;
  const record = asRecord(value, 'config.budgets');
  rejectUnknownKeys(record, BUDGET_KEYS, 'config.budgets');

  const roundTrip = record.round_trip_timeout_ms === undefined
    ? DEFAULT_BUDGETS.roundTripTimeoutMs
    : requireIntegerInRange(
        record.round_trip_timeout_ms,
        1,
        MAX_ROUND_TRIP_TIMEOUT_MS,
        'config.budgets.round_trip_timeout_ms',
      );
  const total = record.total_timeout_ms === undefined
    ? DEFAULT_BUDGETS.totalTimeoutMs
    : requireIntegerInRange(
        record.total_timeout_ms,
        1,
        MAX_TOTAL_TIMEOUT_MS,
        'config.budgets.total_timeout_ms',
      );
  const groups = record.max_credential_groups === undefined
    ? DEFAULT_BUDGETS.maxCredentialGroups
    : requireIntegerInRange(
        record.max_credential_groups,
        1,
        MAX_CREDENTIAL_GROUPS,
        'config.budgets.max_credential_groups',
      );
  const roundTrips = record.max_network_round_trips === undefined
    ? DEFAULT_BUDGETS.maxNetworkRoundTrips
    : requireIntegerInRange(
        record.max_network_round_trips,
        1,
        MAX_NETWORK_ROUND_TRIPS,
        'config.budgets.max_network_round_trips',
      );

  if (roundTrip > total) {
    fail('config.budgets', 'round_trip_timeout_ms must not exceed total_timeout_ms');
  }
  if (roundTrips * roundTrip > total) {
    fail(
      'config.budgets',
      'max_network_round_trips * round_trip_timeout_ms must not exceed total_timeout_ms',
    );
  }
  return Object.freeze({
    roundTripTimeoutMs: roundTrip,
    totalTimeoutMs: total,
    maxCredentialGroups: groups,
    maxNetworkRoundTrips: roundTrips,
  });
}

function parseCredentials(value: unknown): ReadonlyMap<string, CredentialRecord> {
  const record = asRecord(value, 'secret.credentials');
  if (Object.keys(record).length === 0) {
    fail('secret.credentials', 'must contain at least one credential');
  }
  // Map semantics: lookups never hit Object.prototype.
  const credentials = new Map<string, CredentialRecord>();
  for (const ref of Object.keys(record)) {
    const shown = displayRef(ref);
    if (!isValidCredentialRef(ref)) {
      fail(`secret.credentials.${shown}`, 'credential ref is invalid or uses a reserved name');
    }
    const entry = asRecord(record[ref], `secret.credentials.${shown}`);
    rejectUnknownKeys(entry, CREDENTIAL_KEYS, `secret.credentials.${shown}`);
    const username = requireNonEmptyString(entry, 'username', `secret.credentials.${shown}`);
    const password = requireNonEmptyString(entry, 'password', `secret.credentials.${shown}`);
    const scopeId = requireNonEmptyString(entry, 'scope_id', `secret.credentials.${shown}`);
    if (CONTROL_CHARS.test(scopeId)) {
      fail(`secret.credentials.${shown}.scope_id`, 'must not contain control characters');
    }
    const target = parseTarget(entry.target, `secret.credentials.${shown}.target`);
    credentials.set(ref, Object.freeze({ username, password, scopeId, target }));
  }
  return credentials;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export function loadServiceConfig(configJson: unknown, secretJson: unknown): ServiceConfig {
  const config = asRecord(configJson, 'config');
  const secret = asRecord(secretJson, 'secret');
  rejectUnknownKeys(config, CONFIG_KEYS, 'config');
  rejectUnknownKeys(secret, SECRET_KEYS, 'secret');

  const allowlist = parseAllowlist(config.allowlist);
  const specialHosts = parseSpecialHosts(config.special_hosts);
  const budgets = parseBudgets(config.budgets);

  const fingerprintHmacKey = requireNonEmptyString(secret, 'fingerprint_hmac_key', 'secret');
  const fingerprintHmacKeyId = requireNonEmptyString(
    secret,
    'fingerprint_hmac_key_id',
    'secret',
  );
  if (
    CONTROL_CHARS.test(fingerprintHmacKeyId) ||
    fingerprintHmacKeyId.length > MAX_KEY_ID_LENGTH
  ) {
    fail('secret.fingerprint_hmac_key_id', 'must be a short string without control characters');
  }

  const credentials = parseCredentials(secret.credentials);

  return Object.freeze({
    allowlist,
    specialHosts,
    budgets,
    credentials,
    fingerprintHmacKey,
    fingerprintHmacKeyId,
  });
}
