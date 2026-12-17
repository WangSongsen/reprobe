import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';

// ---------------------------------------------------------------------------
// Domain types (shared with the strict config loader)
// ---------------------------------------------------------------------------

export interface TargetTuple {
  readonly host: string;
  readonly port: number;
  readonly path: string;
}

export interface CredentialRecord {
  readonly username: string;
  readonly password: string;
  readonly scopeId: string;
  readonly target: TargetTuple;
}

export type PolicyErrorCode =
  | 'CREDENTIAL_REF_INVALID'
  | 'CREDENTIAL_NOT_FOUND'
  | 'CREDENTIAL_TARGET_MISMATCH'
  | 'ALLOWLIST_DENIED'
  | 'HOST_INVALID'
  | 'PATH_INVALID'
  | 'ADDRESS_DENIED';

export type AddressClass =
  | 'loopback'
  | 'unspecified'
  | 'link_local'
  | 'multicast'
  | 'cloud_metadata'
  | 'private'
  | 'public'
  | 'invalid';

// ---------------------------------------------------------------------------
// Validation primitives (defense in depth: the service re-validates task
// inputs even though the CLI performs schema validation first)
// ---------------------------------------------------------------------------

const CREDENTIAL_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const DANGEROUS_REF_NAMES: ReadonlySet<string> = new Set([
  '__proto__',
  'prototype',
  'constructor',
]);
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
// Bare hostname or IP literal: no URL scheme, no userinfo, no wildcards,
// no whitespace, no path separators. Leading ':' is allowed for IPv6 literals.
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
// Special address classification (SAF-001)
//
// Default deny: loopback, unspecified, link-local, cloud metadata, multicast.
// Private ranges are denied unless the host is explicitly declared as a
// special-address exception (docker lab internal service names).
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
  // Canonical forms only; zone ids are stripped before classification.
  const normalized = ip.toLowerCase().split('%')[0] as string;
  if (normalized === '::1') return 'loopback';
  if (normalized === '::') return 'unspecified';
  if (normalized === 'fd00:ec2::254') return 'cloud_metadata';
  if (normalized.startsWith('fe80:')) return 'link_local';
  if (normalized.startsWith('ff')) return 'multicast';
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return 'private';
  // IPv4-mapped (::ffff:0:0/96) and NAT64 well-known (64:ff9b::/96,
  // RFC 6052) addresses carry an IPv4 address in their low 32 bits; the
  // dial layer reaches that IPv4 (the kernel for v4-mapped, a NAT64
  // translator for 64:ff9b), so classify the embedded address instead of
  // the wrapper — otherwise a rebinding AAAA answer could smuggle a
  // loopback/private/metadata address past SAF-001 as "public".
  const embedded = extractEmbeddedIpv4(normalized);
  if (embedded !== undefined) return classifyIpv4(embedded);
  return 'public';
}

// Trailing dotted-quad suffix (RFC 4291 section 2.2 point 3).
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
// DNS pinning / rebinding defense (SAF-001)
//
// The hostname is resolved exactly once; EVERY resolved address must pass the
// special-address check (a single special address invalidates the resolution,
// defending against rebinding-style answers) and the first address is pinned.
// ---------------------------------------------------------------------------

export type PinOutcome =
  | { readonly ok: true; readonly pinnedIp: string }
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
      // special_hosts is a service-name exception (SAF-001: "Docker lab 使用
      // 显式内部服务名例外"): it never authorizes an IP literal host, even
      // if a set somehow contains one.
      (addressClass === 'private' && !isIpLiteral(host) && specialHosts.has(host));
    if (!allowed) {
      // Never echo the resolved IP: only the denied class is reported.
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
// HMAC fingerprints
//
// HMAC-SHA-256 with the instance key (injected at runtime, never hardcoded).
// The prefix carries the non-secret key id for rotation and replay checks.
// Raw hosts and secret values never appear in fingerprint output.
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
  // Username/password are deliberately excluded: the ref is the canonical
  // identifier and scope/target binding is the identity that matters.
  const digest = hmacHex(
    `${ref}\n${credential.scopeId}\n${credential.target.host}\n` +
      `${String(credential.target.port)}\n${credential.target.path}\n`,
    key,
  );
  return `hmac-sha256:${keyId}:${digest}`;
}

// ---------------------------------------------------------------------------
// Redaction boundary
//
// Logs/errors may carry credential refs, HMAC fingerprints and non-sensitive
// aliases only. Secret values are replaced with a fixed marker.
// ---------------------------------------------------------------------------

export function redactSecrets(text: string, secrets: Iterable<string>): string {
  const unique = [...new Set(secrets)].filter((secret) => secret.length > 0);
  // Longest first so overlapping secrets cannot leak a tail fragment.
  unique.sort((a, b) => b.length - a.length);
  let out = text;
  for (const secret of unique) {
    out = out.split(secret).join(REDACTED);
  }
  return out;
}

// ---------------------------------------------------------------------------
// authorizeProbe: the policy boundary for one probe request
//
// Pure logic; all I/O is injected. Denial paths never invoke dial, and most
// denials also avoid credential lookup and DNS resolution entirely. The check
// order mirrors the design contract's error table:
//   ref syntax -> defensive target validation -> credential lookup ->
//   credential-target binding -> allowlist -> single DNS resolution + pin ->
//   dial the pinned IP (keeping the original host for RTSP Host semantics).
// ---------------------------------------------------------------------------

export interface AuthorizeDeps {
  readonly credentials: ReadonlyMap<string, CredentialRecord>;
  readonly resolveDns: (host: string) => string[] | Promise<string[]>;
  readonly dial: (pinnedIp: string, host: string, port: number, path: string) => unknown;
  readonly fingerprintKey: string;
  readonly fingerprintKeyId: string;
}

export interface AuthorizeSuccess {
  readonly ok: true;
  readonly credential: CredentialRecord;
  readonly pinnedIp: string;
  readonly targetFingerprint: string;
  readonly credentialFingerprint: string;
}

export interface AuthorizeDenial {
  readonly ok: false;
  readonly code: PolicyErrorCode;
  readonly message: string;
  readonly targetFingerprint?: string;
}

export type AuthorizeOutcome = AuthorizeSuccess | AuthorizeDenial;

function truncateRef(ref: string): string {
  return ref.length <= 64 ? ref : `${ref.slice(0, 61)}...`;
}

// Ref names are echoed in error paths: replace anything outside the safe
// charset so error messages cannot be log-injected through a malicious ref
// (control characters would survive into NDJSON evidence lines).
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
  // 1. Credential ref syntax, before any lookup.
  if (!isValidCredentialRef(credentialRef)) {
    // displayRef first: this branch runs before syntax validation, so the
    // ref may contain control characters that must never reach the logs.
    return {
      ok: false,
      code: 'CREDENTIAL_REF_INVALID',
      message: `credential ref is invalid or reserved: ${truncateRef(displayRef(credentialRef))}`,
    };
  }

  // 2. Defensive target validation, before any lookup.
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

  // 3. Credential lookup through Map semantics (no prototype chain).
  const credential = deps.credentials.get(credentialRef);
  if (credential === undefined) {
    return {
      ok: false,
      code: 'CREDENTIAL_NOT_FOUND',
      message: `no credential bound for ref ${truncateRef(credentialRef)}`,
    };
  }

  // 4. Credential-target binding (SAF-002): exact scope + host + port + path.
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

  // 5. Allowlist (SAF-001): exact host + port + path only.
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

  // 6. Resolve exactly once and pin (rebinding defense). The real transport
  // injects an async resolver (node:dns/promises); await it even though the
  // unit-test fakes are synchronous — awaiting a plain array is a no-op.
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

  // 7. Fingerprints, then the single target operation.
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
