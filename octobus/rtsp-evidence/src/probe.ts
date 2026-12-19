// ---------------------------------------------------------------------------
// 三次 attempt 的因果 probe + EvidenceBundle 组装
//
// probe 对通过策略批准的目标执行设计的因果序列：
// 先匿名 DESCRIBE，再用历史 credential，
// 最后是 negative control（相同 username、
// 密码学随机且永不等于历史密码的 password）。
// 每组至多执行一次；一旦某次 attempt 到达终止 outcome，
// 序列立即停止（匿名成功立即停止；
// 参见 Go 领域校验器 internal/domain/evidence.go，
// 本 bundle 必须满足其约束）：
//
//   - anonymous：除 `rejected` 之外的任何结果都终止序列；
//   - historical：只有 `rejected` 和 `accepted` 之后可以继续；
//   - negative：永远是最后一次 attempt。
//
// Budget 是分层的（design §9）：每次 attempt 的 connect 与读取都受
// roundTripTimeoutMs 约束（注入 client），整个方法受 totalTimeoutMs 硬
// 约束。当总 deadline 在某个组开始前就已耗尽时，该组记为
// outcome=timeout / error_class=total_budget_exhausted 且 latency 缺席
// （从未开始 dial）—— probe 返回该结果而不是抛出异常，使调用方可以
// 安全地落入 `inconclusive` 语义。
//
// 脱敏不变量：bundle 及其所有派生 artifact 不含任何 credential 值、
// 不含任何 Authorization header、不含原始目标地址 —— 只包含 outcome
// 枚举、challenge digest（HMAC realm fingerprint）、状态码、latency、
// error class 与 HMAC fingerprint（design §5.2）。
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
// 固定的 v1 probe 规格（design §6.2；Go 领域校验器要求每个 bundle 中
// 恰好是这些值）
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
   * 供 evidence 日志使用的粗粒度 probe 级遥测，不是 verdict：
   * 'complete' 表示因果序列运行到自然停止点，且每条已记录的 attempt
   * 都有确定的 outcome（accepted/rejected）；
   * 'inconclusive' 表示序列被 total budget 截断，或某次 attempt 以
   * timeout/connection/protocol/unsupported-auth 结束。
   */
  readonly outcome: ProbeOutcome;
  readonly elapsedMs: number;
}

// ---------------------------------------------------------------------------
// negative control password 生成
// ---------------------------------------------------------------------------

export function generateNegativePassword(historicalPassword: string): string {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const candidate = randomBytes(18).toString('base64url');
    if (candidate !== historicalPassword) return candidate;
  }
  // 144 位的候选值连续三次与历史密码相同意味着 RNG 损坏；
  // 退化为一个仍不可能等于输入的值。
  return `${randomBytes(18).toString('base64url')}!`;
}

// ---------------------------------------------------------------------------
// 入口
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
      // 硬截断（design §9）：该组未能在 total deadline 之前开始。
      // 从未开始 dial，因此 latency 保持缺席。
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
      // 惰性生成：提前停止时绝不能凭空产生一个 control 秘密值。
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
// client outcome -> attempt 字段归类（design §6.2 字段契约）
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
    // 恶意或损坏的 challenge 绝不能以异常形式逃出 probe；
    // 任何归类意外都是 protocol 错误。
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
      // 冲突的 challenge：记录第一个可解析的 realm，使 evaluator
      // 仍能跨 attempt 比较 fingerprint。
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
    // 'none'：一个不带任何 challenge 的 401。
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

// 记录消耗了 challenge 并携带 Authorization 重发的非匿名 attempt 的
// Digest auth 上下文。最终响应本身不带 challenge
// （是 200 或非 401 状态），因此 realm 取自 client 在本次 attempt 中
// 消耗的 challenge。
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
      // 从未开始 dial：latency 必须显式缺席，绝不能是 0
      // （design §6.2）。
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
        // 后续的 digest 条目仍可能解析成功。
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}
