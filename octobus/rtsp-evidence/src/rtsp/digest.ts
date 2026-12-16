// ---------------------------------------------------------------------------
// HTTP Digest access authentication (RFC 7616 / RFC 2617)
//
// Only Digest is ever generated. Basic is plaintext-over-cleartext and is
// deliberately never turned into an Authorization header: a Basic challenge
// resolves to an unsupported-auth decision upstream (SAF-003).
//
// RFC 7616 defaults: algorithm=MD5, qop absent, stale=false, charset=UTF-8.
// userhash=true is not implemented and is rejected explicitly.
// ---------------------------------------------------------------------------

import { createHash, randomBytes } from 'node:crypto';

import { parseWwwAuthenticate } from './parser.js';

export type DigestAlgorithm = 'MD5' | 'MD5-sess' | 'SHA-256' | 'SHA-256-sess';

export interface DigestChallenge {
  readonly realm: string;
  readonly nonce: string;
  readonly opaque: string | null;
  readonly qop: readonly string[];
  readonly algorithm: DigestAlgorithm;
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
// Challenge parsing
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
      // RFC 7616 section 3.3: a server MUST NOT send duplicate parameters.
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

// Splits a parameter list on commas outside quoted strings.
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
// Authorization generation
// ---------------------------------------------------------------------------

export interface AuthorizationInput {
  readonly username: string;
  readonly password: string;
  readonly method: string;
  readonly uri: string;
  readonly challenge: DigestChallenge;
  readonly cnonce?: string;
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
    // RFC 7616 section 6.1: the -sess variants mix the cnonce into HA1, so
    // without qop=auth the cnonce never reaches the server and it cannot
    // verify the response. Fail closed instead of emitting a doomed
    // Authorization header.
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
// Challenge set decision: Digest vs Basic vs conflict
// ---------------------------------------------------------------------------

export type AuthDecision =
  | { readonly kind: 'digest'; readonly challenge: DigestChallenge; readonly duplicateCount: number }
  | { readonly kind: 'conflict'; readonly message: string }
  | { readonly kind: 'unsupported'; readonly schemes: readonly string[] }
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

// Two Digest challenges describe the same authentication context when their
// realm, nonce, algorithm, qop set and opaque agree. stale is a retry hint,
// not part of the challenge identity.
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
