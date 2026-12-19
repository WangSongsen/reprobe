// ---------------------------------------------------------------------------
// SDP 有效性检查（RFC 8866 session description）
//
// probe 只关心 DESCRIBE 200 的 body 是否是可解析的 SDP 描述
// （EvidenceBundle 的 sdp_valid 仅在 "DESCRIBE 200 + SDP 完整解析成功"
// 时为 true）。空 body 或格式错误的 body 均无效。
// ---------------------------------------------------------------------------

import { MAX_BODY_BYTES as MAX_SDP_BYTES } from './parser.js';

const LINE_PATTERN = /^[a-z]=/;
const CONTROL_BYTES = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

export function isValidSdp(body: Buffer | string): boolean {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  if (buffer.length === 0 || buffer.length > MAX_SDP_BYTES) return false;

  const text = buffer.toString('utf8');
  if (CONTROL_BYTES.test(text)) return false;

  const lines = text.split(/\r\n|\n|\r/).filter((line) => line !== '');
  if (lines.length === 0) return false;

  // 首行必须恰好是协议版本行。
  if (lines[0] !== 'v=0') return false;

  let hasOrigin = false;
  let hasSessionName = false;
  let hasMedia = false;
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i] as string;
    if (!LINE_PATTERN.test(line)) return false;
    if (line.startsWith('o=')) hasOrigin = true;
    if (line.startsWith('s=')) hasSessionName = true;
    if (line.startsWith('m=')) hasMedia = true;
  }
  return hasOrigin && hasSessionName && hasMedia;
}
