// ---------------------------------------------------------------------------
// HTTP Digest 访问认证（RFC 7616 / RFC 2617）
//
// 只生成 Digest。Basic 是明文传输，被有意地绝不转换为
// Authorization header：Basic challenge 在上游解析为 unsupported-auth
// 决策（SAF-003）。
//
// RFC 7616 默认值：algorithm=MD5、qop 缺席、stale=false、charset=UTF-8。
// userhash=true 未实现，并会被显式拒绝。
// ---------------------------------------------------------------------------

import { createHash, randomBytes } from 'node:crypto';

import { parseWwwAuthenticate } from './parser.js';

export type DigestAlgorithm =
  // RFC 7616 默认算法
  | 'MD5'
  // MD5 会话变体（-sess 算法要求 qop=auth，否则 fail closed）
  | 'MD5-sess'
  // SHA-256
  | 'SHA-256'
  // SHA-256 会话变体（-sess 算法要求 qop=auth，否则 fail closed）
  | 'SHA-256-sess';

export interface DigestChallenge {
  // 认证 realm（目标声明）；三组 attempt 的 realm 指纹一致性是判定依据之一
  readonly realm: string;
  // 服务器 nonce（挑战必填，缺失即 challenge_mismatch）
  readonly nonce: string;
  // opaque 值（RFC 7616）；挑战未提供时为 null
  readonly opaque: string | null;
  // qop 列表（小写）；为空表示服务器未提供 qop
  readonly qop: readonly string[];
  // 算法（规范化后的标准名）
  readonly algorithm: DigestAlgorithm;
  // stale 标志（true 表示服务器提示用新 nonce 重试）
  readonly stale: boolean;
}

export class DigestParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DigestParseError';
  }
}

const ALGORITHMS: ReadonlyMap<string, DigestAlgorithm> = new Map([
  ['MD5', 'MD5'],
  ['MD5-SESS', 'MD5-sess'],
  ['SHA-256', 'SHA-256'],
  ['SHA-256-SESS', 'SHA-256-sess'],
]);

// ---------------------------------------------------------------------------
// challenge 解析
// ---------------------------------------------------------------------------

export function parseDigestChallenge(params: string): DigestChallenge {
  const fields = new Map<string, string>();
  for (const part of splitParams(params)) {
    const separator = part.indexOf('=');
    if (separator <= 0) {
      throw new DigestParseError('malformed Digest challenge parameter');
    }
    const name = part.slice(0, separator).trim().toLowerCase();
    const rawValue = part.slice(separator + 1).trim();
    if (fields.has(name)) {
      // RFC 7616 第 3.3 节：服务器绝不能发送重复参数。
      throw new DigestParseError('Digest challenge repeats a parameter');
    }
    fields.set(name, parseParamValue(rawValue));
  }

  const realm = fields.get('realm');
  if (realm === undefined || realm === '') {
    throw new DigestParseError('Digest challenge is missing a realm');
  }
  const nonce = fields.get('nonce');
  if (nonce === undefined || nonce === '') {
    throw new DigestParseError('Digest challenge is missing a nonce');
  }

  let algorithm: DigestAlgorithm = 'MD5';
  const algorithmToken = fields.get('algorithm');
  if (algorithmToken !== undefined) {
    const canonical = ALGORITHMS.get(algorithmToken.toUpperCase());
    if (canonical === undefined) {
      throw new DigestParseError('Digest challenge uses an unsupported algorithm');
    }
    algorithm = canonical;
  }

  let qop: string[] = [];
  const qopToken = fields.get('qop');
  if (qopToken !== undefined) {
    qop = qopToken
      .split(',')
      .map((entry) => entry.trim().toLowerCase())
      .filter((entry) => entry !== '');
    if (qop.length === 0) {
      throw new DigestParseError('Digest challenge carries an empty qop list');
    }
  }

  let stale = false;
  const staleToken = fields.get('stale');
  if (staleToken !== undefined) {
    if (staleToken !== 'true' && staleToken !== 'false') {
      throw new DigestParseError('Digest challenge carries a malformed stale flag');
    }
    stale = staleToken === 'true';
  }

  const charset = fields.get('charset');
  if (charset !== undefined && charset.toUpperCase() !== 'UTF-8') {
    throw new DigestParseError('Digest challenge uses an unsupported charset');
  }

  if (fields.get('userhash') === 'true') {
    throw new DigestParseError('Digest userhash is not supported');
  }

  return { realm, nonce, opaque: fields.get('opaque') ?? null, qop, algorithm, stale };
}

function parseParamValue(raw: string): string {
  if (raw.startsWith('"')) {
    if (raw.length < 2 || !raw.endsWith('"')) {
      throw new DigestParseError('Digest challenge contains an unterminated quoted string');
    }
    let out = '';
    let escaped = false;
    for (const ch of raw.slice(1, -1)) {
      if (escaped) {
        out += ch;
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else {
        out += ch;
      }
    }
    if (escaped) {
      throw new DigestParseError('Digest challenge contains a dangling escape');
    }
    return out;
  }
  if (raw.includes('"')) {
    throw new DigestParseError('Digest challenge contains a malformed quoted string');
  }
  return raw;
}

// 在引号字符串之外按逗号切分参数列表。
function splitParams(params: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  let escaped = false;
  for (const ch of params) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quoted) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      quoted = !quoted;
      current += ch;
      continue;
    }
    if (ch === ',' && !quoted) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

// ---------------------------------------------------------------------------
// cnonce / nc
// ---------------------------------------------------------------------------

export function generateCnonce(): string {
  return randomBytes(16).toString('hex');
}

export function formatNc(counter: number): string {
  return counter.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------------------
// Authorization 生成
// ---------------------------------------------------------------------------

export interface AuthorizationInput {
  // 认证用户名
  readonly username: string;
  // 认证密码（仅用于 HA1 计算，绝不以明文进入 header）
  readonly password: string;
  // 请求方法（RTSP 场景恒为 DESCRIBE）
  readonly method: string;
  // 请求 URI（Digest response 计算与 header 回显使用）
  readonly uri: string;
  // 已解析的 Digest challenge
  readonly challenge: DigestChallenge;
  // cnonce 注入（缺省随机生成 128 位十六进制）
  readonly cnonce?: string;
  // nonce 计数注入（缺省为 1）
  readonly nc?: number;
}

function hashHex(algorithm: 'md5' | 'sha256', value: string): string {
  return createHash(algorithm).update(value, 'utf8').digest('hex');
}

export function generateAuthorization(input: AuthorizationInput): string {
  const { username, password, method, uri, challenge } = input;
  const cnonce = input.cnonce ?? generateCnonce();
  const nc = formatNc(input.nc ?? 1);

  const useQop = challenge.qop.length > 0;
  if (useQop && !challenge.qop.includes('auth')) {
    throw new DigestParseError('Digest challenge offers qop but not auth');
  }
  if (
    !useQop &&
    (challenge.algorithm === 'MD5-sess' || challenge.algorithm === 'SHA-256-sess')
  ) {
    // RFC 7616 第 6.1 节：-sess 变体把 cnonce 混入 HA1，因此没有
    // qop=auth 时 cnonce 永远到不了服务器，服务器无法验证 response。
    // 选择 fail closed 而不是发出注定失败的
    // Authorization header。
    throw new DigestParseError('Digest -sess algorithm requires a qop=auth challenge');
  }

  const family = challenge.algorithm.startsWith('SHA-256') ? 'sha256' : 'md5';
  const a1 = `${username}:${challenge.realm}:${password}`;
  let ha1 = hashHex(family, a1);
  if (challenge.algorithm === 'MD5-sess' || challenge.algorithm === 'SHA-256-sess') {
    ha1 = hashHex(family, `${ha1}:${challenge.nonce}:${cnonce}`);
  }
  const ha2 = hashHex(family, `${method}:${uri}`);
  const response = useQop
    ? hashHex(family, `${ha1}:${challenge.nonce}:${nc}:${cnonce}:auth:${ha2}`)
    : hashHex(family, `${ha1}:${challenge.nonce}:${ha2}`);

  let header =
    `Digest username="${quote(username)}", realm="${quote(challenge.realm)}", ` +
    `nonce="${quote(challenge.nonce)}", uri="${quote(uri)}", response="${response}"`;
  if (challenge.algorithm !== 'MD5') {
    header += `, algorithm=${challenge.algorithm}`;
  }
  if (challenge.opaque !== null) {
    header += `, opaque="${quote(challenge.opaque)}"`;
  }
  if (useQop) {
    header += `, qop=auth, nc=${nc}, cnonce="${cnonce}"`;
  }
  return header;
}

function quote(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

// ---------------------------------------------------------------------------
// challenge 集合决策：Digest vs Basic vs conflict
// ---------------------------------------------------------------------------

export type AuthDecision =
  // 存在一致的 Digest challenge（多个重复 challenge 时取第一个，重复次数见 duplicateCount）
  | { readonly kind: 'digest'; readonly challenge: DigestChallenge; readonly duplicateCount: number }
  // 多个 challenge 相互冲突或解析畸形（fail closed）
  | { readonly kind: 'conflict'; readonly message: string }
  // 只提供非 Digest 方案（如 Basic）；凭据绝不发送（SAF-003）
  | { readonly kind: 'unsupported'; readonly schemes: readonly string[] }
  // 没有任何 challenge
  | { readonly kind: 'none' };

export function decideAuth(wwwAuthenticateValues: readonly string[]): AuthDecision {
  const entries = parseWwwAuthenticate(wwwAuthenticateValues);
  if (entries.length === 0) return { kind: 'none' };

  const digestEntries = entries.filter((entry) => entry.scheme === 'digest');
  if (digestEntries.length === 0) {
    return { kind: 'unsupported', schemes: [...new Set(entries.map((e) => e.scheme))] };
  }

  const challenges: DigestChallenge[] = [];
  for (const entry of digestEntries) {
    try {
      challenges.push(parseDigestChallenge(entry.params));
    } catch {
      return { kind: 'conflict', message: 'malformed Digest challenge in WWW-Authenticate' };
    }
  }

  const first = challenges[0] as DigestChallenge;
  const consistent = challenges.every((challenge) => challengesEquivalent(challenge, first));
  if (!consistent) {
    return { kind: 'conflict', message: 'conflicting Digest challenges received' };
  }
  return { kind: 'digest', challenge: first, duplicateCount: challenges.length };
}

// 当 realm、nonce、algorithm、qop 集合与 opaque 一致时，两个 Digest
// challenge 描述相同的认证上下文。stale 只是重试提示，
// 不属于 challenge 身份的一部分。
function challengesEquivalent(a: DigestChallenge, b: DigestChallenge): boolean {
  return (
    a.realm === b.realm &&
    a.nonce === b.nonce &&
    a.algorithm === b.algorithm &&
    a.opaque === b.opaque &&
    a.qop.length === b.qop.length &&
    a.qop.every((entry) => b.qop.includes(entry))
  );
}
