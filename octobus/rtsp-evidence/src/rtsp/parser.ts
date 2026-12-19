// ---------------------------------------------------------------------------
// RTSP 响应解析（RFC 2326 / RFC 7826，不支持 TCP interleaving）
//
// 严格解析是有意为之：probe 必须能区分健康的 Digest challenge
// 与格式错误或超大的响应。每次拒绝都携带静态错误消息 —— 原始
// 响应字节绝不回显，因此恶意或配置错误的目标无法向我们的
// 错误路径注入内容。
// ---------------------------------------------------------------------------

export const MAX_HEADER_BYTES = 64 * 1024; // header 区域上限（SAF-004 加固）
export const MAX_BODY_BYTES = 256 * 1024; // SDP body 很小；对敌意的声明设上限
export const MAX_HEADER_COUNT = 128;

export type RtspParseErrorCode =
  // 状态行畸形
  | 'MALFORMED_STATUS_LINE'
  // header 行畸形（名称 / 值 / Content-Length 非法）
  | 'MALFORMED_HEADER'
  // WWW-Authenticate challenge 畸形
  | 'MALFORMED_CHALLENGE'
  // header 区域超过上限（64 KiB，SAF-004 加固）
  | 'HEADER_TOO_LARGE'
  // header 数量超过上限（128）
  | 'TOO_MANY_HEADERS'
  // body 超过上限（256 KiB）
  | 'BODY_TOO_LARGE'
  // 响应尚未完整时被消费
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
  // 协议版本（仅接受 RTSP/1.0）
  readonly version: 'RTSP/1.0';
  // 三位状态码（如 401 / 200）
  readonly statusCode: number;
  // reason phrase（可为空）
  readonly reasonPhrase: string;
}

export interface RtspResponse {
  // 解析后的状态行
  readonly statusLine: RtspStatusLine;
  // header 表（小写 key，同名字段保留多值）
  readonly headers: ReadonlyMap<string, readonly string[]>;
  // 响应 body（按 Content-Length 截取；响应未声明 Content-Length 时为空）
  readonly body: Buffer;
}

const STATUS_LINE_PATTERN = /^(RTSP\/1\.0)[ \t]+([0-9]{3})(?:[ \t]+([^\r\n]*))?$/;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SCHEME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// 0x0d（\r）被显式列出：header 值中单独出现的 CR 必须
// 像其他控制字符一样被拒绝。
const VALUE_CONTROL_CHARS = /[\u0000-\u0008\u000a-\u000c\u000d\u000e-\u001f\u007f]/;
// 决定如何切分逗号分隔的 challenge 列表时能识别的 scheme。
// 未知的厂商 scheme 仍可解析；决策层永远只接受 Digest
// （SAF-003）。
const KNOWN_SCHEMES: ReadonlySet<string> = new Set([
  'digest',
  'basic',
  'bearer',
  'negotiate',
  'ntlm',
]);

// ---------------------------------------------------------------------------
// status line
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
// header 块
// ---------------------------------------------------------------------------

interface ParsedHeaderBlock {
  // 解析后的 header 表（小写 key，多值按出现顺序）
  readonly headers: Map<string, string[]>;
  // Content-Length 值；响应未声明时为 null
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
// 面向分片 socket 读取的增量响应累积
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
    // terminator 偏移量恰好就是 header 区域大小（buffer
    // [0, terminator)）；在这里执行同样的上限检查，使超大的区域不能
    // 借 terminator 与最后一块数据同时到达之机混入
    // （而不是在没有 terminator 时先被缓冲）。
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
// WWW-Authenticate challenge 提取
// ---------------------------------------------------------------------------

export interface WwwAuthenticateEntry {
  readonly scheme: string; // 规范化后的小写 token
  readonly params: string; // scheme 之后的原始参数字符串
}

export function parseWwwAuthenticate(values: readonly string[]): WwwAuthenticateEntry[] {
  const entries: WwwAuthenticateEntry[] = [];
  for (const value of values) {
    if (value.trim() === '') {
      throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
    }
    const segments = splitOutsideQuotes(value);
    // 逗号分隔的值可能包含多个 challenge（"Basic ..., Digest ..."），
    // 但逗号同样分隔单个 challenge 内部的参数。以 scheme token 开头、
    // 后随空白字符的 segment 开启一个新 challenge；
    // 其他 segment 是前一个 challenge 的参数。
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

// 当 segment 开启新 challenge 时返回 { scheme, rest }；当它是延续前一个
// challenge 的 name=value 参数时返回 null。
//
// WWW-Authenticate 值中的逗号既分隔 challenge 也分隔参数，因此
// 边界是模糊的；这里采用与 curl 相同的向前看策略：前导 token
// 是已知 scheme 的 segment 开启新 challenge，否则含 '=' 的 segment
// 是参数。单独的未知 token 视为未知 scheme
// （上游 fail closed）。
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
  if (trimmed.includes('=')) return null; // 前一个 challenge 的参数
  if (!SCHEME_PATTERN.test(token)) {
    throw new RtspParseError('MALFORMED_CHALLENGE', 'malformed WWW-Authenticate header');
  }
  return {
    scheme: token,
    rest: boundary === -1 ? '' : trimmed.slice(boundary).trim(),
  };
}

// 在引号字符串之外的逗号处切分。引号内 realm（realm="a,b"）中的逗号
// 绝不能误当作 challenge 分隔符。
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
