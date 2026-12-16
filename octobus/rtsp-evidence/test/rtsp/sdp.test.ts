import { describe, expect, it } from 'vitest';

import { isValidSdp } from '../../src/rtsp/sdp.js';

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const VALID_SDP = [
  'v=0',
  'o=- 0 0 IN IP4 127.0.0.1',
  's=Media Server',
  'c=IN IP4 0.0.0.0',
  't=0 0',
  'm=video 0 RTP/AVP 96',
  'a=rtpmap:96 H264/90000',
  'a=control:trackID=0',
].join('\r\n');

describe('isValidSdp', () => {
  it('accepts a well-formed SDP body', () => {
    expect(isValidSdp(VALID_SDP)).toBe(true);
  });

  it('accepts a Buffer input', () => {
    expect(isValidSdp(Buffer.from(VALID_SDP, 'utf8'))).toBe(true);
  });

  it('accepts LF-only line endings', () => {
    expect(isValidSdp(VALID_SDP.replaceAll('\r\n', '\n'))).toBe(true);
  });

  it('accepts a minimal SDP with v, o, s and m lines', () => {
    const minimal = 'v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n';
    expect(isValidSdp(minimal)).toBe(true);
  });

  it('rejects an empty body', () => {
    expect(isValidSdp('')).toBe(false);
    expect(isValidSdp(Buffer.alloc(0))).toBe(false);
  });

  it('rejects whitespace-only bodies', () => {
    expect(isValidSdp('   \r\n\t')).toBe(false);
  });

  it('rejects a body whose first line is not v=0', () => {
    expect(isValidSdp('o=- 0 0 IN IP4 127.0.0.1\r\n' + VALID_SDP)).toBe(false);
    expect(isValidSdp('v=1\r\n' + VALID_SDP)).toBe(false);
    expect(isValidSdp(VALID_SDP.split('\r\n').slice(1).join('\r\n'))).toBe(false);
  });

  it('rejects SDP missing the o= or s= line', () => {
    const withoutOrigin = VALID_SDP.replace('o=- 0 0 IN IP4 127.0.0.1\r\n', '');
    expect(isValidSdp(withoutOrigin)).toBe(false);
    const withoutSession = VALID_SDP.replace('s=Media Server\r\n', '');
    expect(isValidSdp(withoutSession)).toBe(false);
  });

  it('rejects SDP without any media description', () => {
    const noMedia = VALID_SDP.split('\r\n').filter((l) => !l.startsWith('m=')).join('\r\n');
    expect(isValidSdp(noMedia)).toBe(false);
  });

  it('rejects bodies with malformed lines', () => {
    expect(isValidSdp('v=0\r\nthis is not an sdp line\r\ns=x\r\nm=video 0 RTP/AVP 96\r\n')).toBe(
      false,
    );
    expect(isValidSdp('v=0\r\nnot-sdp\r\n')).toBe(false);
  });

  it('rejects bodies containing NUL or control bytes', () => {
    expect(isValidSdp(VALID_SDP + '\u0000')).toBe(false);
    expect(isValidSdp('v=0\u0001\r\ns=x\r\nm=video 0 RTP/AVP 96\r\n')).toBe(false);
  });

  it('rejects oversized bodies', () => {
    const big = VALID_SDP + 'a=info:' + 'x'.repeat(300 * 1024) + '\r\n';
    expect(isValidSdp(big)).toBe(false);
  });
});
