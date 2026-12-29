import { describe, expect, it, vi } from 'vitest';
import { fpOf } from './rtc.ts';

const FP = Array.from({ length: 32 }, (_, i) => (i * 7).toString(16).padStart(2, '0').toUpperCase()).join(':');
const sdp = (...lines: string[]) => ['v=0', 'o=- 1 2 IN IP4 127.0.0.1', ...lines, ''].join('\r\n');

describe('fpOf (I45: the fingerprint the remote certificate must match)', () => {
  it('takes the one sha-256 fingerprint, upper-cased, from session or media level', () => {
    expect(fpOf(sdp(`a=fingerprint:sha-256 ${FP.toLowerCase()}`))).toBe(FP);
    expect(fpOf(sdp('m=audio 9 UDP/TLS/RTP/SAVPF 111', `a=fingerprint:SHA-256 ${FP}`, 'm=video 9 UDP/TLS/RTP/SAVPF 96', `a=fingerprint:sha-256 ${FP}`))).toBe(FP);
  });
  it('refuses none, two different, another hash, or a malformed value', () => {
    const other = FP.replace(/^../, 'FF');
    expect(fpOf(sdp())).toBeNull();
    expect(fpOf(sdp(`a=fingerprint:sha-256 ${FP}`, `a=fingerprint:sha-256 ${other}`))).toBeNull();
    expect(fpOf(sdp(`a=fingerprint:sha-1 ${FP.slice(0, 59)}`))).toBeNull();
    expect(fpOf(sdp(`a=fingerprint:sha-256 ${FP.slice(3)}`))).toBeNull();
    expect(fpOf(sdp(`a=fingerprint:sha-256 ${FP}`, `a=fingerprint:sha-1 ${FP.slice(0, 59)}`))).toBeNull();
  });
});

vi.mock('../api/http.ts', () => ({ post: async () => ({ ice: [{ urls: ['stun:stun.cloudflare.com:3478'] }] }) }));
vi.mock('../api/session.ts', () => ({ token: () => 't', session: () => ({ acc: 'a' }) }));

/** Just enough RTCPeerConnection: the remote certificate getStats reports is `cert`. */
class FakePC {
  static cert = { fingerprint: FP, fingerprintAlgorithm: 'sha-256' };
  static made: FakePC[] = [];
  constructor() {
    FakePC.made.push(this);
  }
  connectionState = 'new';
  iceGatheringState = 'complete';
  localDescription = { sdp: sdp(`a=fingerprint:sha-256 ${FP}`) };
  closed = false;
  onconnectionstatechange: (() => void) | null = null;
  ontrack = null;
  addTrack() {}
  addEventListener() {}
  async createOffer() {
    return {};
  }
  async createAnswer() {
    return {};
  }
  async setLocalDescription() {}
  async setRemoteDescription() {}
  static second: typeof FakePC.cert | null = null;
  async getStats() {
    return new Map<string, object>([
      ['t', { type: 'transport', remoteCertificateId: 'c' }],
      ['c', { type: 'certificate', ...FakePC.cert }],
      ...(FakePC.second ? ([['t2', { type: 'transport', remoteCertificateId: 'c2' }], ['c2', { type: 'certificate', ...FakePC.second }]] as [string, object][]) : []),
    ]);
  }
  close() {
    this.closed = true;
  }
  connect() {
    this.connectionState = 'connected';
    this.onconnectionstatechange?.();
  }
}

describe('peer: the remote certificate must be the one MLS carried (I45)', () => {
  const run = async (cert: typeof FakePC.cert) => {
    FakePC.cert = cert;
    vi.stubGlobal('RTCPeerConnection', FakePC);
    const { peer } = await import('./rtc.ts');
    const onEnd = vi.fn();
    const p = await peer({ getTracks: () => [] } as unknown as MediaStream, () => {}, onEnd);
    await p.answer(sdp(`a=fingerprint:sha-256 ${FP}`));
    const pc = FakePC.made.at(-1)!;
    pc.connect();
    await new Promise((r) => setTimeout(r, 0));
    return { onEnd, pc };
  };
  it('the same fingerprint keeps the call', async () => {
    const { onEnd, pc } = await run({ fingerprint: FP.toLowerCase(), fingerprintAlgorithm: 'sha-256' });
    expect([onEnd.mock.calls, pc.closed]).toEqual([[], false]);
  });
  it('another fingerprint, or another hash, hangs up as a security failure', async () => {
    for (const cert of [{ fingerprint: FP.replace(/^../, 'FF'), fingerprintAlgorithm: 'sha-256' }, { fingerprint: FP, fingerprintAlgorithm: 'sha-1' }]) {
      const { onEnd, pc } = await run(cert);
      expect([onEnd.mock.calls, pc.closed]).toEqual([[[true]], true]);
    }
  });
  it('every transport counts: a second transport with another certificate hangs up', async () => {
    FakePC.second = { fingerprint: FP.replace(/^../, 'EE'), fingerprintAlgorithm: 'sha-256' };
    const { onEnd } = await run({ fingerprint: FP, fingerprintAlgorithm: 'sha-256' });
    FakePC.second = null;
    expect(onEnd.mock.calls).toEqual([[true]]);
  });
  it('an SDP without exactly one sha-256 fingerprint is refused before any connection', async () => {
    vi.stubGlobal('RTCPeerConnection', FakePC);
    const { peer } = await import('./rtc.ts');
    const p = await peer({ getTracks: () => [] } as unknown as MediaStream, () => {}, () => {});
    await expect(p.answer(sdp())).rejects.toThrow('bad_sdp');
  });
});
