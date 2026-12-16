// ---------------------------------------------------------------------------
// SDP validity check (RFC 8866 session descriptions)
//
// The probe only cares whether a DESCRIBE 200 body is a parseable SDP
// description (EvidenceBundle sdp_valid is true only for "DESCRIBE 200 +
// complete SDP parse success"). Empty or malformed bodies are invalid.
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

  // The first line must be exactly the protocol version line.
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
