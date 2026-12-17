// ---------------------------------------------------------------------------
// rtsp-evidence service: RPC method binding + orchestration
//
// Binds the gen/ts `RTSPEvidenceService.retestRTSPWeakCredential` unary
// method (the only method this capability exposes, design §5.2) and
// orchestrates one probe end to end:
//
//   1. non-blocking single-probe capacity gate (SAF-004) — a busy gate
//      answers ResourceExhausted before any credential parsing, DNS
//      resolution or target work (zero pre-operations, design §9);
//   2. defensive request validation (no I/O);
//   3. policy boundary: authorizeProbe (credential ref -> target ->
//      credential lookup -> credential/scope/target binding -> allowlist ->
//      single DNS resolution + pin);
//   4. the injected probe adapter (real transport) against the pinned IP.
//
// Denial channels (design §9.1): policy denials return a Connect
// PermissionDenied-semantics error AND write a local sanitized failure
// artifact (reason code, no secrets); capacity refusals return
// ResourceExhausted semantics with no artifact. Token/authorization receipt
// verification stays at the OctoBus gateway; this slice only defensively
// checks the receipt ref is present and control-character-free, and the
// receipt value never appears in any artifact.
// ---------------------------------------------------------------------------

import { create } from '@bufbuild/protobuf';

import {
  AttemptKind,
  AttemptOutcome,
  ErrorClass,
  RetestRTSPWeakCredentialResponseSchema,
  type RetestRTSPWeakCredentialRequest,
  type RetestRTSPWeakCredentialResponse,
} from '../../../gen/ts/reprobe/v1/reprobe_pb.js';
import type { ServiceConfig } from './config.js';
import type { ProbeGate } from './concurrency.js';
import { authorizeProbe, type PolicyErrorCode, type TargetTuple } from './policy.js';
import { runProbe, type ProbeInput, type ProbeResult } from './probe.js';

export const SERVICE_METHOD = 'RetestRTSPWeakCredential';
export const COLLECTOR_VERSION = 'rtsp-evidence-0.1.0';

// v1 fixes the attempt deadline and the total budget (design §9); requests
// carrying anything else are schema-invalid and denied before any work.
const FIXED_ATTEMPT_TIMEOUT_MS = 3000;
const FIXED_TOTAL_TIMEOUT_MS = 20000;

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const MAX_RECEIPT_LENGTH = 256;
const MAX_SCOPE_LENGTH = 256;
const MAX_ALIAS_LENGTH = 64;

export type ServiceDenialCode = PolicyErrorCode | 'REQUEST_INVALID';

// Connect-code semantics: PERMISSION_DENIED maps to Connect CodePermissionDenied,
// RESOURCE_EXHAUSTED to Connect CodeResourceExhausted.
export class ServiceError extends Error {
  readonly code: 'PERMISSION_DENIED' | 'RESOURCE_EXHAUSTED';

  constructor(code: 'PERMISSION_DENIED' | 'RESOURCE_EXHAUSTED', message: string) {
    super(message);
    this.name = 'ServiceError';
    this.code = code;
  }
}

export interface FailureArtifact {
  readonly schema: 'reprobe.failure.v1';
  readonly failure_id: string;
  readonly method: typeof SERVICE_METHOD;
  readonly run_id: string;
  readonly reason_code: ServiceDenialCode;
  readonly message: string;
  readonly target_fingerprint?: string;
  readonly occurred_at: string;
  readonly evidence: false;
}

export interface EvidenceLogLine {
  readonly method: typeof SERVICE_METHOD;
  readonly run_id: string;
  readonly evidence_id: string;
  readonly audit_event_id: string;
  readonly target_fingerprint: string;
  readonly outcome: ProbeResult['outcome'];
  readonly elapsed_ms: number;
  readonly attempts: readonly {
    readonly kind: string;
    readonly outcome: string;
    readonly error_class: string | null;
    readonly realm_fingerprint: string | null;
  }[];
}

export interface EvidenceServiceDeps {
  readonly config: ServiceConfig;
  readonly gate: ProbeGate;
  readonly resolveDns: (host: string) => string[] | Promise<string[]>;
  // Policy checkpoint (T8 contract): authorizeProbe invokes it exactly once
  // on success and never on denial. The real transport lives in `probe`.
  readonly dial: (pinnedIp: string, host: string, port: number, path: string) => unknown;
  readonly probe: (input: ProbeInput) => Promise<ProbeResult>;
  readonly writeFailureArtifact: (artifact: FailureArtifact) => void;
  readonly writeEvidenceLog: (line: string) => void;
  readonly generateEvidenceId: () => string;
  readonly generateAuditEventId: () => string;
  readonly generateFailureId: () => string;
}

export interface RtspEvidenceService {
  readonly retestRTSPWeakCredential: (
    request: RetestRTSPWeakCredentialRequest,
  ) => Promise<RetestRTSPWeakCredentialResponse>;
}

export function createRtspEvidenceService(deps: EvidenceServiceDeps): RtspEvidenceService {
  return {
    async retestRTSPWeakCredential(request) {
      const gateResult = await deps.gate.run(() => executeProbe(deps, request));
      if (!gateResult.ok) {
        // Non-blocking capacity refusal: the request performed zero
        // credential, DNS and target operations and was never queued.
        throw new ServiceError('RESOURCE_EXHAUSTED', gateResult.message);
      }
      return gateResult.value;
    },
  };
}

async function executeProbe(
  deps: EvidenceServiceDeps,
  request: RetestRTSPWeakCredentialRequest,
): Promise<RetestRTSPWeakCredentialResponse> {
  // 1. Defensive request validation — static messages, zero I/O, zero
  //    credential/DNS/target work.
  const invalid = validateRequestFields(request);
  if (invalid !== null) return deny(deps, request, 'REQUEST_INVALID', invalid);

  // 2. Policy boundary. Every denial returns before DNS/target work except
  //    the single sanctioned resolution inside authorizeProbe.
  const target: TargetTuple = { host: request.host, port: request.port, path: request.path };
  const outcome = await authorizeProbe(
    target,
    request.scopeId,
    request.credentialRef,
    deps.config.allowlist,
    deps.config.specialHosts,
    {
      credentials: deps.config.credentials,
      resolveDns: deps.resolveDns,
      dial: deps.dial,
      fingerprintKey: deps.config.fingerprintHmacKey,
      fingerprintKeyId: deps.config.fingerprintHmacKeyId,
    },
  );
  if (!outcome.ok) {
    return deny(deps, request, outcome.code, outcome.message, outcome.targetFingerprint);
  }

  // 3. Probe. The service budgets cap the request (a task can never amplify
  //    them); transport, attempt kinds and round-trip limits stay owned by
  //    the probe policy.
  const evidenceId = deps.generateEvidenceId();
  const auditEventId = deps.generateAuditEventId();
  const result = await deps.probe({
    target: { host: target.host, connectHost: outcome.pinnedIp, port: target.port, path: target.path },
    credential: outcome.credential,
    roundTripTimeoutMs: Math.min(deps.config.budgets.roundTripTimeoutMs, request.attemptTimeoutMs),
    totalTimeoutMs: Math.min(deps.config.budgets.totalTimeoutMs, request.totalTimeoutMs),
    runId: request.runId,
    evidenceId,
    fingerprintKeyId: deps.config.fingerprintHmacKeyId,
    fingerprintKey: deps.config.fingerprintHmacKey,
    targetFingerprint: outcome.targetFingerprint,
    collectorVersion: COLLECTOR_VERSION,
  });

  // 4. Sanitized NDJSON evidence log line (design §11.4): run ID, evidence
  //    ID, target hash, method, outcome enum, elapsed and error classes —
  //    never credential values, Authorization or raw targets.
  deps.writeEvidenceLog(
    `${JSON.stringify(evidenceLogLine(request, result, evidenceId, auditEventId, outcome.targetFingerprint))}\n`,
  );

  return create(RetestRTSPWeakCredentialResponseSchema, {
    evidence: result.bundle,
    auditEventId,
  });
}

function validateRequestFields(request: RetestRTSPWeakCredentialRequest): string | null {
  if (!IDENTIFIER_PATTERN.test(request.runId)) {
    return 'request run_id is not a valid identifier';
  }
  if (isEmptyOrControl(request.scopeId) || request.scopeId.length > MAX_SCOPE_LENGTH) {
    return 'request scope_id must be a short string without control characters';
  }
  if (isEmptyOrControl(request.authorizationReceiptRef) || request.authorizationReceiptRef.length > MAX_RECEIPT_LENGTH) {
    return 'request authorization_receipt_ref must be present';
  }
  if (
    request.targetAlias !== '' &&
    (CONTROL_CHARS.test(request.targetAlias) || request.targetAlias.length > MAX_ALIAS_LENGTH)
  ) {
    return 'request target_alias must be a short string without control characters';
  }
  if (request.attemptTimeoutMs !== FIXED_ATTEMPT_TIMEOUT_MS) {
    return `request attempt_timeout_ms must equal the fixed v1 budget (${FIXED_ATTEMPT_TIMEOUT_MS} ms)`;
  }
  if (request.totalTimeoutMs !== FIXED_TOTAL_TIMEOUT_MS) {
    return `request total_timeout_ms must equal the fixed v1 budget (${FIXED_TOTAL_TIMEOUT_MS} ms)`;
  }
  return null;
}

function isEmptyOrControl(value: string): boolean {
  return value.length === 0 || CONTROL_CHARS.test(value);
}

function deny(
  deps: EvidenceServiceDeps,
  request: RetestRTSPWeakCredentialRequest,
  reasonCode: ServiceDenialCode,
  message: string,
  targetFingerprint?: string,
): never {
  deps.writeFailureArtifact({
    schema: 'reprobe.failure.v1',
    failure_id: deps.generateFailureId(),
    method: SERVICE_METHOD,
    run_id: IDENTIFIER_PATTERN.test(request.runId) ? request.runId : '[invalid]',
    reason_code: reasonCode,
    message,
    ...(targetFingerprint === undefined ? {} : { target_fingerprint: targetFingerprint }),
    occurred_at: new Date().toISOString(),
    evidence: false,
  });
  throw new ServiceError('PERMISSION_DENIED', message);
}

function evidenceLogLine(
  request: RetestRTSPWeakCredentialRequest,
  result: ProbeResult,
  evidenceId: string,
  auditEventId: string,
  targetFingerprint: string,
): EvidenceLogLine {
  return {
    method: SERVICE_METHOD,
    run_id: request.runId,
    evidence_id: evidenceId,
    audit_event_id: auditEventId,
    target_fingerprint: targetFingerprint,
    outcome: result.outcome,
    elapsed_ms: result.elapsedMs,
    attempts: result.bundle.attempts.map((attempt) => ({
      kind: (AttemptKind[attempt.kind] ?? 'UNSPECIFIED').toLowerCase(),
      outcome: (AttemptOutcome[attempt.outcome] ?? 'UNSPECIFIED').toLowerCase(),
      error_class:
        attempt.errorClass === undefined
          ? null
          : (ErrorClass[attempt.errorClass] ?? 'UNSPECIFIED').toLowerCase(),
      realm_fingerprint: attempt.realmFingerprint ?? null,
    })),
  };
}
