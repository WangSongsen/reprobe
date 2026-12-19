import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';

// ---------------------------------------------------------------------------
// 领域类型（与严格 config 加载器共享）
// ---------------------------------------------------------------------------

export interface TargetTuple {
  // 探测目标的裸主机名或公网 IP 字面量（不含 URL scheme、userinfo 与通配符）；服务解析一次并 pin（防重绑定攻击）
  readonly host: string;
  // 目标端口
  readonly port: number;
  // RTSP 路径（如 /stream），以 / 开头
  readonly path: string;
}

export interface CredentialRecord {
  // 凭据用户名；秘密值只存在于内存，绝不进入 evidence 或日志
  readonly username: string;
  // 凭据密码；秘密值只存在于内存，绝不进入 evidence 或日志
  readonly password: string;
  // 凭据绑定的授权域标识（对应 proto scope_id）；跨 scope 引用将被拒绝
  readonly scopeId: string;
  // 凭据绑定的目标（SAF-002：scope + host + port + path 完全一致才放行）
  readonly target: TargetTuple;
}

export type PolicyErrorCode =
  // credential ref 语法非法或命中保留名（__proto__ 等）
  | 'CREDENTIAL_REF_INVALID'
  // ref 未绑定任何凭据
  | 'CREDENTIAL_NOT_FOUND'
  // 凭据与 scope/target 绑定不一致（SAF-002）
  | 'CREDENTIAL_TARGET_MISMATCH'
  // 目标不在 allowlist 中
  | 'ALLOWLIST_DENIED'
  // host 不是裸主机名或 IP 字面量
  | 'HOST_INVALID'
  // path 不以 / 开头或含控制字符
  | 'PATH_INVALID'
  // DNS 解析出的地址类别未获授权（pin 拒绝）
  | 'ADDRESS_DENIED';

export type AddressClass =
  // 回环地址（127.0.0.0/8、::1），默认拒绝
  | 'loopback'
  // 未指定地址（0.0.0.0、::），默认拒绝
  | 'unspecified'
  // 链路本地地址（169.254.0.0/16、fe80::/10），默认拒绝
  | 'link_local'
  // 组播地址，默认拒绝
  | 'multicast'
  // 云元数据地址（169.254.169.254、fd00:ec2::254），默认拒绝
  | 'cloud_metadata'
  // 私有网段（RFC 1918、fc00::/7），默认拒绝，除非 host 命中 special_hosts 例外
  | 'private'
  // 公网地址，允许
  | 'public'
  // 非 IP 字面量或无法分类，拒绝
  | 'invalid';

// ---------------------------------------------------------------------------
// 校验原语（纵深防御：即使 CLI 已先做 schema 校验，service 仍会重新校验
// task 输入）
// ---------------------------------------------------------------------------

const CREDENTIAL_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const DANGEROUS_REF_NAMES: ReadonlySet<string> = new Set([
  '__proto__',
  'prototype',
  'constructor',
]);
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
// 裸主机名或 IP 字面量：不含 URL scheme、不含 userinfo、不含通配符、
// 不含空白字符、不含路径分隔符。IPv6 字面量允许以 ':' 开头。
const HOST_PATTERN = /^[A-Za-z0-9:][A-Za-z0-9._:-]*$/;
const MAX_HOST_LENGTH = 253;
const MAX_PATH_LENGTH = 1024;
export const REDACTED = '[REDACTED]';

export function isValidCredentialRef(ref: string): boolean {
  return CREDENTIAL_REF_PATTERN.test(ref) && !DANGEROUS_REF_NAMES.has(ref);
}

export function validateHost(host: string): boolean {
  return (
    host.length > 0 &&
    host.length <= MAX_HOST_LENGTH &&
    HOST_PATTERN.test(host) &&
    !CONTROL_CHARS.test(host)
  );
}

export function validatePath(path: string): boolean {
  return (
    path.length > 0 &&
    path.length <= MAX_PATH_LENGTH &&
    path.startsWith('/') &&
    !CONTROL_CHARS.test(path)
  );
}

export function isIpLiteral(host: string): boolean {
  return isIP(host) !== 0;
}

// ---------------------------------------------------------------------------
// 特殊地址分类（SAF-001）
//
// 默认拒绝：loopback、unspecified、link-local、云 metadata、multicast。
// 私有网段默认拒绝，除非该 host 被显式声明为特殊地址例外
// （docker lab 内部 service name）。
// ---------------------------------------------------------------------------

export function classifyAddress(ip: string): AddressClass {
  const kind = isIP(ip);
  if (kind === 4) return classifyIpv4(ip);
  if (kind === 6) return classifyIpv6(ip);
  return 'invalid';
}

function classifyIpv4(ip: string): AddressClass {
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return 'invalid';
  }
  const [a, b, c, d] = parts as [number, number, number, number];
  if (a === 127) return 'loopback';
  if (a === 0) return 'unspecified';
  if (a === 169 && b === 254) {
    return c === 169 && d === 254 ? 'cloud_metadata' : 'link_local';
  }
  if (a >= 224 && a <= 239) return 'multicast';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  return 'public';
}

function classifyIpv6(ip: string): AddressClass {
  // 仅接受规范形式；zone id 在分类之前剥离。
  const normalized = ip.toLowerCase().split('%')[0] as string;
  if (normalized === '::1') return 'loopback';
  if (normalized === '::') return 'unspecified';
  if (normalized === 'fd00:ec2::254') return 'cloud_metadata';
  if (normalized.startsWith('fe80:')) return 'link_local';
  if (normalized.startsWith('ff')) return 'multicast';
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return 'private';
  // IPv4-mapped（::ffff:0:0/96）与 NAT64 well-known（64:ff9b::/96，
  // RFC 6052）地址在其低 32 位中携带一个 IPv4 地址；dial 层实际到达的
  // 是这个 IPv4（v4-mapped 由内核处理，64:ff9b 由 NAT64 转换器处理），
  // 因此应分类内嵌地址而非外层包装 —— 否则一次 rebinding 的 AAAA
  // 应答可把 loopback/private/metadata 地址伪装成 "public" 混过
  // SAF-001。
  const embedded = extractEmbeddedIpv4(normalized);
  if (embedded !== undefined) return classifyIpv4(embedded);
  return 'public';
}

// 结尾的 dotted-quad 后缀（RFC 4291 第 2.2 节第 3 点）。
const DOTTED_QUAD_RE = /^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function dottedQuadToHex(normalized: string): string {
  const quad = DOTTED_QUAD_RE.exec(normalized);
  if (!quad) return normalized;
  const high = (Number(quad[2]) << 8) | Number(quad[3]);
  const low = (Number(quad[4]) << 8) | Number(quad[5]);
  return `${quad[1]}${high.toString(16)}:${low.toString(16)}`;
}

function expandIpv6Groups(normalized: string): readonly string[] | undefined {
  const halves = normalized.split('::');
  if (halves.length > 2) return undefined;
  const left = halves[0] === '' ? [] : (halves[0] as string).split(':');
  const right =
    halves.length === 2 && halves[1] !== '' ? (halves[1] as string).split(':') : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return undefined;
  return [...left, ...Array<string>(missing).fill('0'), ...right];
}

function extractEmbeddedIpv4(normalized: string): string | undefined {
  const groups = expandIpv6Groups(dottedQuadToHex(normalized));
  if (groups === undefined) return undefined;
  const isMapped =
    groups[5] === 'ffff' && groups.slice(0, 5).every((group) => group === '0');
  const isNat64 =
    groups[0] === '64' &&
    groups[1] === 'ff9b' &&
    groups.slice(2, 6).every((group) => group === '0');
  if (!isMapped && !isNat64) return undefined;
  const high = parseInt(groups[6] as string, 16);
  const low = parseInt(groups[7] as string, 16);
  if (!Number.isInteger(high) || !Number.isInteger(low)) return undefined;
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

// ---------------------------------------------------------------------------
// DNS pin / rebinding 防御（SAF-001）
//
// 主机名恰好解析一次；解析出的每一个地址都必须通过特殊地址检查
// （只要有一个特殊地址，整个解析结果即无效，以此防御 rebinding 式应答），
// 且 pin 第一个地址。
// ---------------------------------------------------------------------------

export type PinOutcome =
  // pin 成功：解析出的每个地址都通过特殊地址检查，pinnedIp 是 pin 住的第一个地址，后续 dial 只连它
  | { readonly ok: true; readonly pinnedIp: string }
  // pin 拒绝：解析为空或含未授权地址类别；message 为静态文本，绝不回显解析出的 IP
  | { readonly ok: false; readonly code: 'ADDRESS_DENIED'; readonly message: string };

export function pinAddress(
  resolved: readonly string[],
  host: string,
  specialHosts: ReadonlySet<string>,
): PinOutcome {
  if (resolved.length === 0) {
    return {
      ok: false,
      code: 'ADDRESS_DENIED',
      message: 'no addresses resolved for target',
    };
  }
  for (const address of resolved) {
    const addressClass = classifyAddress(address);
    const allowed =
      addressClass === 'public' ||
      // special_hosts 是 service name 例外（SAF-001："Docker lab 使用显式
      // 内部服务名例外"）：它从不放行 IP 字面量 host，即使集合中不知何故
      // 包含一个也不会。
      (addressClass === 'private' && !isIpLiteral(host) && specialHosts.has(host));
    if (!allowed) {
      // 绝不回显解析出的 IP：只上报被拒绝的类别。
      return {
        ok: false,
        code: 'ADDRESS_DENIED',
        message: `resolved address class ${addressClass} is not authorized for this target`,
      };
    }
  }
  return { ok: true, pinnedIp: resolved[0] as string };
}

// ---------------------------------------------------------------------------
// HMAC fingerprint
//
// 使用实例密钥的 HMAC-SHA-256（运行时注入，绝不硬编码）。
// 前缀携带非敏感的 key id，用于轮换与重放检查。
// 原始 host 与秘密值绝不出现在 fingerprint 输出中。
// ---------------------------------------------------------------------------

function hmacHex(input: string, key: string): string {
  return createHmac('sha256', key).update(input).digest('hex');
}

export function computeTargetFingerprint(
  target: TargetTuple,
  key: string,
  keyId: string,
): string {
  const digest = hmacHex(`${target.host}\n${String(target.port)}\n${target.path}\n`, key);
  return `hmac-sha256:${keyId}:${digest}`;
}

export function computeCredentialFingerprint(
  ref: string,
  credential: CredentialRecord,
  key: string,
  keyId: string,
): string {
  // username/password 被有意排除：ref 是规范标识符，
  // scope/target 绑定才是关键的身份。
  const digest = hmacHex(
    `${ref}\n${credential.scopeId}\n${credential.target.host}\n` +
      `${String(credential.target.port)}\n${credential.target.path}\n`,
    key,
  );
  return `hmac-sha256:${keyId}:${digest}`;
}

// ---------------------------------------------------------------------------
// 脱敏边界
//
// 日志/错误只能携带 credential ref、HMAC fingerprint 与非敏感别名。
// 秘密值一律替换为固定标记。
// ---------------------------------------------------------------------------

export function redactSecrets(text: string, secrets: Iterable<string>): string {
  const unique = [...new Set(secrets)].filter((secret) => secret.length > 0);
  // 先替换最长的，使相互重叠的秘密不会泄漏尾部片段。
  unique.sort((a, b) => b.length - a.length);
  let out = text;
  for (const secret of unique) {
    out = out.split(secret).join(REDACTED);
  }
  return out;
}

// ---------------------------------------------------------------------------
// authorizeProbe：单个 probe 请求的策略边界
//
// 纯逻辑；所有 I/O 均注入。拒绝路径绝不调用 dial，多数拒绝还
// 完全避免 credential 查询与 DNS 解析。检查顺序与设计契约的错误表
// 一致：
//   ref 语法 -> 防御性 target 校验 -> credential 查询 ->
//   credential-target 绑定 -> allowlist -> 单次 DNS 解析 + pin ->
//   dial 被 pin 的 IP（保留原始 host 用于 RTSP Host 语义）。
// ---------------------------------------------------------------------------

export interface AuthorizeDeps {
  // 凭据表：ref -> 绑定记录；用 Map 语义查询，绝不命中原型链
  readonly credentials: ReadonlyMap<string, CredentialRecord>;
  // DNS 解析注入（真实 transport 为 node:dns/promises）；authorizeProbe 对每个 host 恰好解析一次并 pin
  readonly resolveDns: (host: string) => string[] | Promise<string[]>;
  // 目标 dial 注入：authorizeProbe 成功时恰好调用一次，拒绝路径绝不调用（T8 契约）
  readonly dial: (pinnedIp: string, host: string, port: number, path: string) => unknown;
  // HMAC-SHA-256 指纹密钥（运行时注入，绝不硬编码，绝不进入证据链）
  readonly fingerprintKey: string;
  // 指纹密钥版本标识（非机密，进入 fingerprint 前缀用于轮换与校验方选择）
  readonly fingerprintKeyId: string;
}

export interface AuthorizeSuccess {
  readonly ok: true;
  // 通过绑定校验的凭据记录（scope + host + port + path 与请求一致）
  readonly credential: CredentialRecord;
  // DNS pin 住的第一个地址；probe 只 dial 它（防 rebinding）
  readonly pinnedIp: string;
  // 目标的 HMAC-SHA-256 指纹（hmac-sha256:<key_id>:<hex>），证据链以此引用目标而不泄漏明文
  readonly targetFingerprint: string;
  // 凭据的 HMAC 指纹（ref + scope/target 绑定），有意排除 username/password
  readonly credentialFingerprint: string;
}

export interface AuthorizeDenial {
  readonly ok: false;
  // 拒绝原因码（与设计契约的错误表一致）
  readonly code: PolicyErrorCode;
  // 静态错误消息（经过脱敏，绝不携带秘密或解析出的地址）
  readonly message: string;
  // 目标指纹；绑定不符 / allowlist / 地址拒绝路径附带，供审计关联目标
  readonly targetFingerprint?: string;
}

export type AuthorizeOutcome = AuthorizeSuccess | AuthorizeDenial;

function truncateRef(ref: string): string {
  return ref.length <= 64 ? ref : `${ref.slice(0, 61)}...`;
}

// ref 名称会出现在错误路径中：替换安全字符集之外的任何内容，
// 使错误消息无法通过恶意 ref 注入日志
// （控制字符会原样进入 NDJSON evidence 行）。
export function displayRef(ref: string): string {
  return /^[A-Za-z0-9._-]+$/.test(ref) ? ref : '<invalid>';
}

export async function authorizeProbe(
  target: TargetTuple,
  scopeId: string,
  credentialRef: string,
  allowlist: readonly TargetTuple[],
  specialHosts: ReadonlySet<string>,
  deps: AuthorizeDeps,
): Promise<AuthorizeOutcome> {
  // 1. credential ref 语法检查，先于任何查询。
  if (!isValidCredentialRef(credentialRef)) {
    // 先调用 displayRef：此分支在语法校验之前执行，因此 ref 中可能
    // 含有绝不能进入日志的控制字符。
    return {
      ok: false,
      code: 'CREDENTIAL_REF_INVALID',
      message: `credential ref is invalid or reserved: ${truncateRef(displayRef(credentialRef))}`,
    };
  }

  // 2. 防御性 target 校验，先于任何查询。
  if (!validateHost(target.host)) {
    return {
      ok: false,
      code: 'HOST_INVALID',
      message: 'target host is not a bare hostname or IP literal',
    };
  }
  if (!validatePath(target.path)) {
    return {
      ok: false,
      code: 'PATH_INVALID',
      message: 'target path must start with "/" and contain no control characters',
    };
  }

  // 3. 通过 Map 语义查询 credential（不经过原型链）。
  const credential = deps.credentials.get(credentialRef);
  if (credential === undefined) {
    return {
      ok: false,
      code: 'CREDENTIAL_NOT_FOUND',
      message: `no credential bound for ref ${truncateRef(credentialRef)}`,
    };
  }

  // 4. credential-target 绑定（SAF-002）：scope + host + port + path 完全一致。
  const bound = credential.target;
  if (
    credential.scopeId !== scopeId ||
    bound.host !== target.host ||
    bound.port !== target.port ||
    bound.path !== target.path
  ) {
    return {
      ok: false,
      code: 'CREDENTIAL_TARGET_MISMATCH',
      message: `credential ref ${truncateRef(credentialRef)} is not bound to this scope/target`,
      targetFingerprint: computeTargetFingerprint(
        target,
        deps.fingerprintKey,
        deps.fingerprintKeyId,
      ),
    };
  }

  // 5. allowlist（SAF-001）：仅要求 host + port + path 完全一致。
  const listed = allowlist.some(
    (entry) =>
      entry.host === target.host &&
      entry.port === target.port &&
      entry.path === target.path,
  );
  if (!listed) {
    return {
      ok: false,
      code: 'ALLOWLIST_DENIED',
      message: 'target is not in the configured allowlist',
      targetFingerprint: computeTargetFingerprint(
        target,
        deps.fingerprintKey,
        deps.fingerprintKeyId,
      ),
    };
  }

  // 6. 恰好解析一次并 pin（rebinding 防御）。真实 transport 注入异步
  // resolver（node:dns/promises）；即使单元测试的 fake 是同步的也要
  // await —— 对普通数组 await 是空操作。
  const resolved = isIpLiteral(target.host) ? [target.host] : await deps.resolveDns(target.host);
  const pinned = pinAddress(resolved, target.host, specialHosts);
  if (!pinned.ok) {
    return {
      ok: false,
      code: 'ADDRESS_DENIED',
      message: pinned.message,
      targetFingerprint: computeTargetFingerprint(
        target,
        deps.fingerprintKey,
        deps.fingerprintKeyId,
      ),
    };
  }

  // 7. 计算 fingerprint，然后执行唯一一次目标操作。
  const targetFingerprint = computeTargetFingerprint(
    target,
    deps.fingerprintKey,
    deps.fingerprintKeyId,
  );
  const credentialFingerprint = computeCredentialFingerprint(
    credentialRef,
    credential,
    deps.fingerprintKey,
    deps.fingerprintKeyId,
  );
  deps.dial(pinned.pinnedIp, target.host, target.port, target.path);
  return {
    ok: true,
    credential,
    pinnedIp: pinned.pinnedIp,
    targetFingerprint,
    credentialFingerprint,
  };
}
