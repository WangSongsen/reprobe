// ---------------------------------------------------------------------------
// Three-attempt causal probe + EvidenceBundle assembly
//
// The probe runs the design's causal sequence against a policy-approved
// target: an anonymous DESCRIBE, then the historical credential, then a
// negative control (same username, cryptographically random password that
// never equals the historical one). Each group runs at most once; the
// sequence stops as soon as an attempt reaches a terminal outcome
// (anonymous success stops immediately; see the Go domain validator in
// internal/domain/evidence.go, which this bundle must satisfy):
//
//   - anonymous:    anything but `rejected` ends the sequence;
//   - historical:   only `rejected` and `accepted` may be followed;
//   - negative:     always the last attempt.
//
// Budgets are layered (design §9): every attempt's connect and reads are
// bounded by roundTripTimeoutMs (injected into the client), and the whole
// method is hard-bounded by totalTimeoutMs. When the total deadline expires
// before a group can start, that group is recorded with
// outcome=timeout / error_class=total_budget_exhausted and an absent
// latency (dialing never started) — the probe returns this result instead
// of throwing, so the caller can safely fall into `inconclusive` semantics.
//
// Redaction invariants: the bundle and every derived artifact contain no
// credential values, no Authorization headers and no raw target addresses —
// only outcome enums, challenge digests (HMAC realm fingerprints), status
// codes, latencies, error classes and HMAC fingerprints (design §5.2).
// ---------------------------------------------------------------------------

import { createHmac, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';

import { create } from '@bufbuild/protobuf';
import { timestampNow, type Timestamp } from '@bufbuild/protobuf/wkt';

import {
  AttemptKind,
  AttemptOutcome,
  AttemptSchema,
  AuthScheme,
  ErrorClass,
  EvidenceBundleSchema,
  type Attempt,
  type EvidenceBundle,
} from '../../../gen/ts/reprobe/v1/reprobe_pb.js';
import {
  decideAuth,
  parseDigestChallenge,
} from './rtsp/digest.js';
import { parseWwwAuthenticate } from './rtsp/parser.js';
import { isValidSdp } from './rtsp/sdp.js';
import {
  performDescribe,
  type DescribeOutcome,
  type DescribeTarget,
  type DigestCredential,
  type SocketLike,
} from './rtsp/client.js';
import type { CredentialRecord } from './policy.js';

// ---------------------------------------------------------------------------
// Fixed v1 probe spec (design §6.2; the Go domain validator requires exactly
// these values in every bundle)
// ---------------------------------------------------------------------------

export const EVIDENCE_SCHEMA_VERSION = 'reprobe.evidence.v1';
export const PROBE_PROTOCOL = 'rtsp';
export const PROBE_METHOD = 'DESCRIBE';
export const PROBE_TIMEOUT_MS = 3000;
export const PROBE_CREDENTIAL_GROUPS = 3;
export const PROBE_MAX_ROUND_TRIPS = 6;

export type ProbeOutcome = 'complete' | 'inconclusive';

export interface ProbeInput {
  readonly target: DescribeTarget;
  readonly credential: CredentialRecord;
  readonly roundTripTimeoutMs: number;
  readonly totalTimeoutMs: number;
  readonly runId: string;
  readonly evidenceId: string;
  readonly fingerprintKeyId: string;
  readonly fingerprintKey: string;
  readonly targetFingerprint: string;
  readonly collectorVersion: string;
  readonly collectedAt?: Timestamp;
  readonly dial?: (connectHost: string, port: number) => Promise<SocketLike>;
  readonly now?: () => number;
  readonly userAgent?: string;
  readonly randomPassword?: (historicalPassword: string) => string;
}

export interface ProbeResult {
  readonly bundle: EvidenceBundle;
  /**
   * Coarse probe-level telemetry for the evidence log, not a verdict:
   * 'complete' means the causal sequence ran to its natural stop and every
   * recorded attempt has a definitive outcome (accepted/rejected);
   * 'inconclusive' means the sequence was truncated by the total budget or
   * some attempt ended in timeout/connection/protocol/unsupported-auth.
   */
  readonly outcome: ProbeOutcome;
  readonly elapsedMs: number;
}

// ---------------------------------------------------------------------------
// Negative-control password generation
// ---------------------------------------------------------------------------

export function generateNegativePassword(historicalPassword: string): string {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const candidate = randomBytes(18).toString('base64url');
    if (candidate !== historicalPassword) return candidate;
  }
  // A 144-bit candidate colliding with the historical password three times
  // means a broken RNG; fail to a value that still cannot equal the input.
  return `${randomBytes(18).toString('base64url')}!`;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

interface AttemptStep {
  readonly kind: AttemptKind;
  readonly id: string;
}

const STEPS: readonly AttemptStep[] = [
  { kind: AttemptKind.ANONYMOUS, id: 'ev-anonymous' },
  { kind: AttemptKind.HISTORICAL_CREDENTIAL, id: 'ev-historical' },
  { kind: AttemptKind.NEGATIVE_CONTROL, id: 'ev-negative' },
];

export async function runProbe(input: ProbeInput): Promise<ProbeResult> {
  const now = input.now ?? (() => performance.now());
  const startedAt = now();
  const deadline = startedAt + input.totalTimeoutMs;
  const attempts: Attempt[] = [];

  for (const step of STEPS) {
    const remaining = deadline - now();
    if (remaining <= 0) {
      // Hard truncation (design §9): the group could not start before the
      // total deadline. Dialing never started, so latency stays absent.
      attempts.push(
        create(AttemptSchema, {
          id: step.id,
          kind: step.kind,
          outcome: AttemptOutcome.TIMEOUT,
          errorClass: ErrorClass.TOTAL_BUDGET_EXHAUSTED,
        }),
      );
      break;
    }

    let credential: DigestCredential | null = null;
    if (step.kind === AttemptKind.HISTORICAL_CREDENTIAL) {
      credential = { username: input.credential.username, password: input.credential.password };
    } else if (step.kind === AttemptKind.NEGATIVE_CONTROL) {
      // Generated lazily: an early stop must not even mint a control secret.
      const randomPassword = input.randomPassword ?? generateNegativePassword;
      credential = {
        username: input.credential.username,
        password: randomPassword(input.credential.password),
      };
    }

    const describe = await performDescribe(
      {
        host: input.target.host,
        connectHost: input.target.connectHost,
        port: input.target.port,
        path: input.target.path,
      },
      credential,
      {
        roundTripTimeoutMs: Math.min(input.roundTripTimeoutMs, remaining),
        dial: input.dial,
        now,
        userAgent: input.userAgent,
      },
    );

    const fields = classifyDescribe(describe, step.kind, input.fingerprintKey, input.fingerprintKeyId);
    attempts.push(create(AttemptSchema, { id: step.id, kind: step.kind, ...fields }));
    if (isTerminal(step.kind, fields.outcome)) break;
  }

  const bundle = create(EvidenceBundleSchema, {
    schemaVersion: EVIDENCE_SCHEMA_VERSION,
    evidenceId: input.evidenceId,
    runId: input.runId,
    fingerprintKeyId: input.fingerprintKeyId,
    targetFingerprint: input.targetFingerprint,
    probe: {
      protocol: PROBE_PROTOCOL,
      method: PROBE_METHOD,
      timeoutMs: PROBE_TIMEOUT_MS,
      credentialGroups: PROBE_CREDENTIAL_GROUPS,
      maxNetworkRoundTrips: PROBE_MAX_ROUND_TRIPS,
    },
    attempts,
    collectorVersion: input.collectorVersion,
    collectedAt: input.collectedAt ?? timestampNow(),
  });

  return {
    bundle,
    outcome: overallOutcome(attempts),
    elapsedMs: Math.round(Math.max(0, now() - startedAt)),
  };
}

function isTerminal(kind: AttemptKind, outcome: AttemptOutcome): boolean {
  if (kind === AttemptKind.ANONYMOUS) return outcome !== AttemptOutcome.REJECTED;
  return outcome !== AttemptOutcome.REJECTED && outcome !== AttemptOutcome.ACCEPTED;
}

function overallOutcome(attempts: readonly Attempt[]): ProbeOutcome {
  const definitive = attempts.every(
    (attempt) =>
      attempt.outcome === AttemptOutcome.ACCEPTED || attempt.outcome === AttemptOutcome.REJECTED,
  );
  return definitive ? 'complete' : 'inconclusive';
}

// ---------------------------------------------------------------------------
// Client outcome -> attempt field classification (design §6.2 field contract)
// ---------------------------------------------------------------------------

interface AttemptFields {
  readonly outcome: AttemptOutcome;
  readonly rtspStatus?: number;
  readonly authScheme?: AuthScheme;
  readonly realmFingerprint?: string;
  readonly sdpValid?: boolean;
  readonly errorClass?: ErrorClass;
  readonly latencyMs?: number;
}

function fingerprint(realm: string, key: string, keyId: string): string {
  return `hmac-sha256:${keyId}:${createHmac('sha256', key).update(realm).digest('hex')}`;
}

function authSchemeEnum(scheme: string): AuthScheme {
  if (scheme === 'basic') return AuthScheme.BASIC;
  if (scheme === 'digest') return AuthScheme.DIGEST;
  return AuthScheme.OTHER;
}

function classifyDescribe(
  describe: DescribeOutcome,
  kind: AttemptKind,
  key: string,
  keyId: string,
): AttemptFields {
  try {
    if (describe.kind === 'unsupported_auth') {
      return {
        outcome: AttemptOutcome.UNSUPPORTED_AUTH,
        rtspStatus: describe.statusCode,
        authScheme: authSchemeEnum(describe.scheme),
        errorClass: ErrorClass.UNSUPPORTED_AUTH_SCHEME,
        latencyMs: describe.latencyMs,
      };
    }
    if (describe.kind === 'error') return classifyError(describe);
    return classifyResponse(describe, kind, key, keyId);
  } catch {
    // A hostile or broken challenge must never escape the probe as an
    // exception; every classification surprise is a protocol error.
    return {
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      errorClass: ErrorClass.MALFORMED_RTSP,
      latencyMs: describe.latencyMs,
    };
  }
}

function classifyResponse(
  describe: Extract<DescribeOutcome, { kind: 'response' }>,
  kind: AttemptKind,
  key: string,
  keyId: string,
): AttemptFields {
  const { statusCode, latencyMs } = describe;

  if (statusCode === 200) {
    const sdpValid = isValidSdp(describe.body);
    const auth = digestAuthFields(describe, kind, key, keyId);
    if (sdpValid) {
      return { outcome: AttemptOutcome.ACCEPTED, rtspStatus: 200, sdpValid: true, latencyMs, ...auth };
    }
    return {
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      errorClass: ErrorClass.INVALID_SDP,
      rtspStatus: 200,
      sdpValid: false,
      latencyMs,
      ...auth,
    };
  }

  if (statusCode === 401) {
    const wwwAuthenticate = describe.headers.get('www-authenticate') ?? [];
    const decision = decideAuth(wwwAuthenticate);
    if (decision.kind === 'digest') {
      return {
        outcome: AttemptOutcome.REJECTED,
        rtspStatus: 401,
        authScheme: AuthScheme.DIGEST,
        realmFingerprint: fingerprint(decision.challenge.realm, key, keyId),
        latencyMs,
      };
    }
    if (decision.kind === 'unsupported') {
      return {
        outcome: AttemptOutcome.UNSUPPORTED_AUTH,
        rtspStatus: 401,
        authScheme: authSchemeEnum(decision.schemes[0] ?? 'unknown'),
        errorClass: ErrorClass.UNSUPPORTED_AUTH_SCHEME,
        latencyMs,
      };
    }
    if (decision.kind === 'conflict') {
      // Conflicting challenges: record the first parseable realm so the
      // evaluator can still compare fingerprints across attempts.
      const realm = firstDigestRealm(wwwAuthenticate);
      if (realm !== undefined) {
        return {
          outcome: AttemptOutcome.PROTOCOL_ERROR,
          errorClass: ErrorClass.CHALLENGE_MISMATCH,
          rtspStatus: 401,
          authScheme: AuthScheme.DIGEST,
          realmFingerprint: fingerprint(realm, key, keyId),
          latencyMs,
        };
      }
      return {
        outcome: AttemptOutcome.PROTOCOL_ERROR,
        errorClass: ErrorClass.MALFORMED_RTSP,
        rtspStatus: 401,
        latencyMs,
      };
    }
    // 'none': a 401 without any challenge.
    return {
      outcome: AttemptOutcome.PROTOCOL_ERROR,
      errorClass: ErrorClass.MALFORMED_RTSP,
      rtspStatus: 401,
      latencyMs,
    };
  }

  return {
    outcome: AttemptOutcome.PROTOCOL_ERROR,
    errorClass: ErrorClass.UNEXPECTED_STATUS,
    rtspStatus: statusCode,
    latencyMs,
    ...digestAuthFields(describe, kind, key, keyId),
  };
}

// Records the Digest auth context for non-anonymous attempts that consumed a
// challenge and resent with Authorization. The final response itself carries
// no challenge (it is a 200 or a non-401 status), so the realm comes from the
// challenge the client consumed on this attempt.
function digestAuthFields(
  describe: Extract<DescribeOutcome, { kind: 'response' }>,
  kind: AttemptKind,
  key: string,
  keyId: string,
): { readonly authScheme?: AuthScheme; readonly realmFingerprint?: string } {
  if (kind === AttemptKind.ANONYMOUS || describe.requestsSent < 2) return {};
  const realm = describe.challengeRealm;
  if (realm === undefined) return {};
  return {
    authScheme: AuthScheme.DIGEST,
    realmFingerprint: fingerprint(realm, key, keyId),
  };
}

function classifyError(describe: Extract<DescribeOutcome, { kind: 'error' }>): AttemptFields {
  const { errorClass, latencyMs } = describe;
  switch (errorClass) {
    case 'deadline_exceeded':
      return { outcome: AttemptOutcome.TIMEOUT, errorClass: ErrorClass.DEADLINE_EXCEEDED, latencyMs };
    case 'dns_failure':
      // Dialing never started: latency must be explicitly absent, never 0
      // (design §6.2).
      return { outcome: AttemptOutcome.CONNECTION_ERROR, errorClass: ErrorClass.DNS_FAILURE };
    case 'connection_refused':
      return {
        outcome: AttemptOutcome.CONNECTION_ERROR,
        errorClass: ErrorClass.CONNECTION_REFUSED,
        latencyMs,
      };
    case 'connection_reset':
      return {
        outcome: AttemptOutcome.CONNECTION_ERROR,
        errorClass: ErrorClass.CONNECTION_RESET,
        latencyMs,
      };
    case 'io_error':
      return { outcome: AttemptOutcome.CONNECTION_ERROR, errorClass: ErrorClass.IO_ERROR, latencyMs };
    case 'challenge_mismatch':
    case 'malformed_rtsp':
    default:
      return {
        outcome: AttemptOutcome.PROTOCOL_ERROR,
        errorClass: ErrorClass.MALFORMED_RTSP,
        latencyMs,
      };
  }
}

function firstDigestRealm(values: readonly string[]): string | undefined {
  try {
    for (const entry of parseWwwAuthenticate(values)) {
      if (entry.scheme !== 'digest') continue;
      try {
        return parseDigestChallenge(entry.params).realm;
      } catch {
        // A later digest entry may still parse.
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}
