// ---------------------------------------------------------------------------
// rtsp-evidence service：RPC 方法绑定 + 编排
//
// 绑定 gen/ts 的 `RTSPEvidenceService.retestRTSPWeakCredential` unary
// 方法（本 capability 暴露的唯一方法，design §5.2），并端到端编排一次
// probe：
//
//   1. 非阻塞的单 probe 容量 gate（SAF-004）—— gate 被占用时，在任何
//      credential 解析、DNS 解析或目标操作之前就以 ResourceExhausted
//      应答（零前置操作，design §9）；
//   2. 防御性请求校验（无 I/O）；
//   3. 策略边界：authorizeProbe（credential ref -> target ->
//      credential 查询 -> credential/scope/target 绑定 -> allowlist ->
//      单次 DNS 解析 + pin）；
//   4. 注入的 probe adapter（真实 transport）针对被 pin 的 IP 执行。
//
// 拒绝通道（design §9.1）：策略拒绝返回 Connect
// PermissionDenied 语义的错误，并写入本地经过脱敏的
// failure artifact（只有 reason code，不含秘密）；容量拒绝返回
// ResourceExhausted 语义且不产生 artifact。Token/authorization
// receipt 校验留在 OctoBus gateway；本切片只做防御性检查：
// receipt ref 存在且不含控制字符，receipt 值绝不进入任何
// artifact。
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

// v1 固定了 attempt deadline 与 total budget（design §9）；携带其他值的
// 请求属于 schema 非法，在任何操作之前即被拒绝。
const FIXED_ATTEMPT_TIMEOUT_MS = 3000;
const FIXED_TOTAL_TIMEOUT_MS = 20000;

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const MAX_RECEIPT_LENGTH = 256;
const MAX_SCOPE_LENGTH = 256;
const MAX_ALIAS_LENGTH = 64;

export type ServiceDenialCode = PolicyErrorCode | 'REQUEST_INVALID';

// Connect code 语义：PERMISSION_DENIED 映射到 Connect CodePermissionDenied，
// RESOURCE_EXHAUSTED 映射到 Connect CodeResourceExhausted。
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
  // 策略检查点（T8 契约）：authorizeProbe 在成功时恰好调用它一次，
  // 拒绝时从不调用。真实 transport 位于 `probe`。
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
        // 非阻塞的容量拒绝：该请求执行了零次 credential、DNS 与目标
        // 操作，且从未被排队。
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
  // 1. 防御性请求校验 —— 静态消息，零 I/O，零 credential/DNS/target
  //    操作。
  const invalid = validateRequestFields(request);
  if (invalid !== null) return deny(deps, request, 'REQUEST_INVALID', invalid);

  // 2. 策略边界。除 authorizeProbe 内部那一次获准的解析之外，所有拒绝
  //    都在 DNS/target 操作之前返回。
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

  // 3. probe。service 的 budget 是请求的上限（task 永远无法放大
  //    它们）；transport、attempt 种类与 round-trip 限制仍归 probe
  //    policy 所有。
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

  // 4. 经过脱敏的 NDJSON evidence 日志行（design §11.4）：run ID、
  //    evidence ID、target 哈希、method、outcome 枚举、elapsed 与 error
  //    class —— 绝不包含 credential 值、Authorization 或原始 target。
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
