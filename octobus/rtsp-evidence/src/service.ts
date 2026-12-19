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

// 服务拒绝码：策略拒绝码（PolicyErrorCode）加上请求 schema 非法的 REQUEST_INVALID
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
  // 失败 artifact 的 schema 版本（恒为 reprobe.failure.v1）
  readonly schema: 'reprobe.failure.v1';
  // 本次失败的唯一 ID（服务生成）
  readonly failure_id: string;
  // 触发失败的 RPC 方法（恒为 RetestRTSPWeakCredential）
  readonly method: typeof SERVICE_METHOD;
  // 请求的 run_id；非法时降级为 '[invalid]'，绝不因此阻断 artifact 写出
  readonly run_id: string;
  // 脱敏拒绝原因码（REQUEST_INVALID 或策略拒绝码）
  readonly reason_code: ServiceDenialCode;
  // 静态拒绝消息（不含秘密、不含原始目标）
  readonly message: string;
  // 目标指纹；仅策略拒绝路径附带，容量拒绝不产生 artifact
  readonly target_fingerprint?: string;
  // 失败发生时间（服务侧时钟，ISO 8601）
  readonly occurred_at: string;
  // 判别字段：恒为 false（failure artifact 不含 evidence 内容）
  readonly evidence: false;
}

export interface EvidenceLogLine {
  // 服务方法名（恒为 RetestRTSPWeakCredential）
  readonly method: typeof SERVICE_METHOD;
  // 请求的 run_id，与网关访问日志 User-Agent "reprobe/<run_id>" 关联审计（FR-008）
  readonly run_id: string;
  // 证据包唯一 ID（与 evidence bundle 回显一致）
  readonly evidence_id: string;
  // 审计事件 ID（与网关 access.log 记录关联）
  readonly audit_event_id: string;
  // 目标 HMAC 指纹（不泄漏明文目标地址）
  readonly target_fingerprint: string;
  // probe 级粗粒度 outcome（complete / inconclusive），不是 verdict
  readonly outcome: ProbeResult['outcome'];
  // probe 总耗时（整数毫秒，单调时钟）
  readonly elapsed_ms: number;
  // 各 attempt 的脱敏摘要（枚举名均为小写）
  readonly attempts: readonly {
    // attempt 类别（anonymous / historical_credential / negative_control）
    readonly kind: string;
    // attempt outcome 枚举名（accepted / rejected / …）
    readonly outcome: string;
    // 错误类别枚举名；ACCEPTED 与 REJECTED 时为 null
    readonly error_class: string | null;
    // 认证 realm 的 HMAC 指纹；目标未发出挑战时为 null
    readonly realm_fingerprint: string | null;
  }[];
}

export interface EvidenceServiceDeps {
  // 通过严格校验的服务配置（allowlist / special_hosts / budgets / 凭据表 / 指纹密钥）
  readonly config: ServiceConfig;
  // 非阻塞的单 probe 容量 gate（SAF-004）；被占用时立即 ResourceExhausted，不排队
  readonly gate: ProbeGate;
  // DNS 解析注入；authorizeProbe 对每个 host 恰好解析一次并 pin（防重绑定）
  readonly resolveDns: (host: string) => string[] | Promise<string[]>;
  // 策略检查点（T8 契约）：authorizeProbe 在成功时恰好调用它一次，
  // 拒绝时从不调用。真实 transport 位于 `probe`。
  readonly dial: (pinnedIp: string, host: string, port: number, path: string) => unknown;
  // probe 适配器注入（真实 transport 执行三次因果 attempt 并组装 evidence bundle）
  readonly probe: (input: ProbeInput) => Promise<ProbeResult>;
  // 拒绝路径写出脱敏 failure artifact（只含 reason code 与指纹，不含秘密）
  readonly writeFailureArtifact: (artifact: FailureArtifact) => void;
  // 写出脱敏 NDJSON evidence 日志行（design §11.4）
  readonly writeEvidenceLog: (line: string) => void;
  // evidence 包 ID 生成器（服务生成；注入以便测试控制）
  readonly generateEvidenceId: () => string;
  // 审计事件 ID 生成器（与网关 access.log 关联）
  readonly generateAuditEventId: () => string;
  // failure artifact ID 生成器
  readonly generateFailureId: () => string;
}

export interface RtspEvidenceService {
  // 绑定 gen/ts 的 unary 方法：对单个 RTSP 目标执行弱口令复测（匿名 → 历史凭据 → 负向对照），返回脱敏证据包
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
