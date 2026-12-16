// ---------------------------------------------------------------------------
// RTSP response parsing (RFC 2326 / RFC 7826, TCP interleaving not supported)
//
// Strict parsing is intentional: the probe must distinguish a healthy Digest
// challenge from a malformed or oversized response. Every rejection carries a
// static error message — raw response bytes are never echoed, so a malicious
// or misconfigured target cannot inject content into our error paths.
// ---------------------------------------------------------------------------

export const MAX_HEADER_BYTES = 64 * 1024; // header region cap (SAF-004 hardening)
export const MAX_BODY_BYTES = 256 * 1024; // SDP bodies are small; cap hostile claims
export const MAX_HEADER_COUNT = 128;

export type RtspParseErrorCode =
  | 'MALFORMED_STATUS_LINE'
  | 'MALFORMED_HEADER'
  | 'MALFORMED_CHALLENGE'
  | 'HEADER_TOO_LARGE'
  | 'TOO_MANY_HEADERS'
  | 'BODY_TOO_LARGE'
  | 'INCOMPLETE_RESPONSE';

export class RtspParseError extends Error {
  readonly code: RtspParseErrorCode;

  constructor(code: RtspParseErrorCode, message: string) {
    super(message);
    this.name = 'RtspParseError';
    this.code = code;
  }
}

export interface RtspStatusLine {
  readonly version: 'RTSP/1.0';
  readonly statusCode: number;
  readonly reasonPhrase: string;
}

export interface RtspResponse {
  readonly statusLine: RtspStatusLine;
  readonly headers: ReadonlyMap<string, readonly string[]>;
  readonly body: Buffer;
}

const STATUS_LINE_PATTERN = /^(RTSP\/1\.0)[ \t]+([0-9]{3})(?:[ \t]+([^\r\n]*))?$/;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SCHEME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// 0x0d (\r) is listed explicitly: a bare CR inside a header value must be
// rejected just like every other control character.
const VALUE_CONTROL_CHARS = /[\u0000-\u0008\u000a-\u000c\u000d\u000e-\u001f\u007f]/;
// Schemes we can name when deciding how to split a comma-separated challenge
// list. Unknown vendor schemes still parse; the decision layer only ever
// accepts Digest (SAF-003).
const KNOWN_SCHEMES: ReadonlySet<string> = new Set([
  'digest',
  'basic',
  'bearer',
  'negotiate',
  'ntlm',
]);

// ---------------------------------------------------------------------------
// Status line
// ---------------------------------------------------------------------------

export function parseStatusLine(line: string): RtspStatusLine {
  const cleaned = line.replace(/[\r\n]+$/, '');
  const match = STATUS_LINE_PATTERN.exec(cleaned);
  if (match === null) {
    throw new RtspParseError('MALFORMED_STATUS_LINE', 'malformed RTSP status line');
  }
  return {
    version: 'RTSP/1.0',
    statusCode: Number(match[2]),
    reasonPhrase: match[3] ?? '',
  };
}

// ---------------------------------------------------------------------------
// Header block
// ---------------------------------------------------------------------------

interface ParsedHeaderBlock {
  readonly headers: Map<string, string[]>;
  readonly contentLength: number | null;
}

function parseHeaderLines(lines: readonly string[]): ParsedHeaderBlock {
  if (lines.length > MAX_HEADER_COUNT) {
    throw new RtspParseError('TOO_MANY_HEADERS', 'RTSP response carries too many headers');
  }
  const headers = new Map<string, string[]>();
  let contentLength: number | null = null;
  for (const rawLine of lines) {
    const separator = rawLine.indexOf(':');
    if (separator <= 0) {
      throw new RtspParseError('MALFORMED_HEADER', 'malformed RTSP header line');
    }
    const name = rawLine.slice(0, separator).trim();
    const value = rawLine.slice(separator + 1).trim();
    if (!HEADER_NAME_PATTERN.test(name)) {
      throw new RtspParseError('MALFORMED_HEADER', 'malformed RTSP header name');
    }
    if (VALUE_CONTROL_CHARS.test(value)) {
      throw new RtspParseError('MALFORMED_HEADER', 'RTSP header value contains control characters');
    }
    const key = name.toLowerCase();
    const existing = headers.get(key);
    if (existing === undefined) {
      headers.set(key, [value]);
    } else {
      existing.push(value);
    }
    if (key === 'content-length') {
      const parsed = parseContentLength(value);
      if (contentLength !== null && contentLength !== parsed) {
        throw new RtspParseError('MALFORMED_HEADER', 'conflicting Content-Length headers');
      }
      contentLength = parsed;
    }
  }
  return { headers, contentLength };
}

function parseContentLength(value: string): number {
  if (!/^[0-9]+$/.test(value)) {
    throw new RtspParseError('MALFORMED_HEADER', 'malformed Content-Length header');
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw new RtspParseError('MALFORMED_HEADER', 'malformed Content-Length header');
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// Incremental response accumulation for fragmented socket reads
// ---------------------------------------------------------------------------

const CRLFCRLF = Buffer.from('\r\n\r\n');

export class ResponseAccumulator {
  private buffer: Buffer = Buffer.alloc(0);
  private state: 'headers' | 'body' | 'done' = 'headers';
  private parsed: RtspResponse | null = null;
  private pendingStatusLine: RtspStatusLine | null = null;
  private pendingHeaders: Map<string, string[]> | null = null;
  private bodyNeeded = 0;

  push(chunk: Buffer): void {
    if (this.state === 'done' || chunk.length === 0) return;
    this.buffer = this.buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.buffer, chunk]);
    this.advance();
  }

  get isComplete(): boolean {
    return this.state === 'done';
  }

  response(): RtspResponse {
    if (this.parsed === null) {
      throw new RtspParseError('INCOMPLETE_RESPONSE', 'RTSP response is not complete yet');
    }
    return this.parsed;
  }

  private advance(): void {
    if (this.state === 'headers') {
      this.advanceHeaders();
    } else if (this.state === 'body') {
      this.advanceBody();
    }
  }

  private advanceHeaders(): void {
    const terminator = this.buffer.indexOf(CRLFCRLF);
    if (terminator === -1) {
      if (this.buffer.length > MAX_HEADER_BYTES) {
        throw new RtspParseError('HEADER_TOO_LARGE', 'RTSP response headers exceed the size cap');
      }
      return;
    }
    // The terminator offset is exactly the header region size (buffer
    // [0, terminator)); enforce the same cap here so an oversized region
    // cannot sneak in when the terminator arrives together with the last
    // chunk instead of being buffered without it.
    if (terminator > MAX_HEADER_BYTES) {
      throw new RtspParseError('HEADER_TOO_LARGE', 'RTSP response headers exceed the size cap');
    }
    const headerRegion = this.buffer.subarray(0, terminator).toString('latin1');
    const lines = headerRegion.split('\r\n');
    const statusLine = parseStatusLine(lines[0] as string);
    const { headers, contentLength } = parseHeaderLines(lines.slice(1));

    let bodyLength = 0;
    if (contentLength !== null) {
      if (contentLength > MAX_BODY_BYTES) {
        throw new RtspParseError('BODY_TOO_LARGE', 'RTSP response body exceeds the size cap');
      }
      bodyLength = contentLength;
    }

    this.buffer = this.buffer.subarray(terminator + CRLFCRLF.length);
    this.bodyNeeded = bodyLength;
    if (bodyLength === 0) {
      this.parsed = { statusLine, headers, body: Buffer.alloc(0) };
      this.state = 'done';
      return;
    }
    this.pendingStatusLine = statusLine;
    this.pendingHeaders = headers;
    this.state = 'body';
    this.advanceBody();
  }

  private advanceBody(): void {
    if (this.buffer.length < this.bodyNeeded) return;
    if (this.pendingStatusLine === null || this.pendingHeaders === null) {
      throw new RtspParseError('INCOMPLETE_RESPONSE', 'RTSP response is not complete yet');
    }
    const body = Buffer.from(this.buffer.subarray(0, this.bodyNeeded));
    this.parsed = {
      statusLine: this.pendingStatusLine,
      headers: this.pendingHeaders,
      body,
    };
    this.pendingStatusLine = null;
    this.pendingHeaders = null;
    this.state = 'done';
  }
}

// ---------------------------------------------------------------------------
// WWW-Authenticate challenge extraction
// ---------------------------------------------------------------------------

export interface WwwAuthenticateEntry {
  readonly scheme: string; // normalized lowercase token
  readonly params: string; // raw parameter string after the scheme
}

export function parseWwwAuthenticate(values: readonly string[]): WwwAuthenticateEntry[] {
  const entries: WwwAuthenticateEntry[] = [];
  for (const value of values) {
    if (value.trim() === '') {
      throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
    }
    const segments = splitOutsideQuotes(value);
    // A comma-separated value may hold several challenges ("Basic ..., Digest ...")
    // but commas also separate parameters inside one challenge. A segment that
    // begins with a scheme token followed by whitespace starts a new challenge;
    // any other segment is a parameter of the challenge before it.
    let current: { scheme: string; parts: string[] } | null = null;
    for (const segment of segments) {
      const start = parseChallengeStart(segment);
      if (start !== null) {
        if (current !== null) {
          entries.push({
            scheme: current.scheme.toLowerCase(),
            params: current.parts.filter((part) => part !== '').join(', '),
          });
        }
        current = { scheme: start.scheme, parts: [start.rest] };
      } else {
        if (current === null) {
          throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
        }
        current.parts.push(segment.trim());
      }
    }
    if (current !== null) {
      entries.push({
        scheme: current.scheme.toLowerCase(),
        params: current.parts.filter((part) => part !== '').join(', '),
      });
    }
  }
  return entries;
}

// Returns { scheme, rest } when the segment starts a new challenge, or null
// when it is a name=value parameter continuing the previous challenge.
//
// The comma in a WWW-Authenticate value separates either challenges or
// parameters, so the boundary is ambiguous; the same lookahead curl uses:
// a segment whose leading token is a known scheme starts a new challenge, and
// a segment containing '=' is otherwise a parameter. A bare unknown token is
// treated as an unknown scheme (fail-closed upstream).
function parseChallengeStart(segment: string): { scheme: string; rest: string } | null {
  const trimmed = segment.trim();
  const boundary = trimmed.search(/[ \t=]/);
  const token = (boundary === -1 ? trimmed : trimmed.slice(0, boundary)).trim();
  if (KNOWN_SCHEMES.has(token.toLowerCase())) {
    if (!SCHEME_PATTERN.test(token)) {
      throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
    }
    return {
      scheme: token,
      rest: boundary === -1 ? '' : trimmed.slice(boundary).trim(),
    };
  }
  if (trimmed.includes('=')) return null; // parameter of the previous challenge
  if (!SCHEME_PATTERN.test(token)) {
    throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
  }
  return {
    scheme: token,
    rest: boundary === -1 ? '' : trimmed.slice(boundary).trim(),
  };
}

// Splits on commas that are not inside quoted strings. A comma inside a
// quoted realm (realm="a,b") must not be mistaken for a challenge separator.
function splitOutsideQuotes(value: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  let escaped = false;
  for (const ch of value) {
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
