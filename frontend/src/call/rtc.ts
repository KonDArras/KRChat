// The one place RTCPeerConnection and getUserMedia live (a checks.sh sink). Media goes peer to peer
// (DTLS-SRTP); the SDP that names the peer's DTLS fingerprint arrived inside MLS, signed by its device (I45).
import { post } from '../api/http.ts';
import { session, token } from '../api/session.ts';
import { TurnRes } from '../../../shared/calls.ts';

let ice: { at: number; acc?: string; servers: RTCIceServer[] } | null = null;
/** ICE servers from account/turn (STUN, plus TURN when configured), reused for 50 minutes: credentials last 1 h. */
async function iceServers(): Promise<RTCIceServer[]> {
  const acc = session()?.acc; // never another account's credentials after a logout on this device
  if (ice && ice.acc === acc && Date.now() - ice.at < 50 * 60_000) return ice.servers;
  const r = await post('/api/account/turn', {}, TurnRes, token());
  ice = { at: Date.now(), acc, servers: r.ice };
  return r.ice;
}

/** Microphone, and the camera capped at 640×480 and 24 fps. Ask only from a tap. */
export const media = (video: boolean) =>
  navigator.mediaDevices.getUserMedia({ audio: true, video: video ? { width: { max: 640 }, height: { max: 480 }, frameRate: { max: 24 } } : false });
/** The rear camera, no microphone, for scanning the link QR: frames stay on the device. */
export const rearCamera = () => navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });

/** The SDP's one sha-256 DTLS fingerprint (upper-case hex with colons); null when there is none, several, or another hash. */
export function fpOf(sdp: string): string | null {
  const fps = new Set([...sdp.matchAll(/^a=fingerprint:(\S+) (\S+)\s*$/gm)].map((m) => `${m[1]!.toLowerCase()} ${m[2]!.toUpperCase()}`));
  const [f] = fps;
  if (fps.size !== 1 || !f?.startsWith('sha-256 ')) return null;
  return /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(f.slice(8)) ? f.slice(8) : null;
}

export type Peer = {
  offer(): Promise<string>;
  answer(sdp: string): Promise<string>;
  accept(sdp: string): Promise<void>;
  close(): void;
  /** Files only: the data channel, once open and the fingerprint is checked. */
  channel: Promise<RTCDataChannel>;
};
/** Messages that arrive before the page listens (the other side may be ready first) are kept, then handed over. */
const early = new WeakMap<RTCDataChannel, unknown[]>();
/** A data channel's messages (files: sealed pieces, each checked against its hash before use). */
export const onData = (ch: RTCDataChannel, f: (data: unknown) => void) => void ((ch.onmessage = (e) => f(e.data)), early.get(ch)?.splice(0).forEach(f));
/** P2P files never get TURN: STUN only. */
const STUN_ONLY: RTCIceServer[] = [{ urls: ['stun:stun.cloudflare.com:3478'] }];

/**
 * One peer connection: media (`local`) for a call, or a data channel for a file (`local` null). `onEnd(bad)` runs once
 * when it fails, or (`bad`) when the remote certificate's fingerprint isn't the one in the SDP that MLS carried: then
 * the whole call hangs up (I45). close() ends it without onEnd.
 */
export async function peer(local: MediaStream | null, onRemote: (s: MediaStream) => void, onEnd: (bad: boolean) => void): Promise<Peer> {
  const pc = new RTCPeerConnection({ iceServers: local ? await iceServers() : STUN_ONLY });
  for (const tr of local?.getTracks() ?? []) pc.addTrack(tr, local!);
  let want: string | null = null;
  let done = false;
  let verified = () => {};
  const checked = new Promise<void>((r) => (verified = r));
  let opened: (d: RTCDataChannel) => void = () => {};
  const channel = Promise.all([new Promise<RTCDataChannel>((r) => (opened = r)), checked]).then(([d]) => d);
  const ready = (d: RTCDataChannel) => {
    d.binaryType = 'arraybuffer';
    early.set(d, []);
    d.onmessage = (e) => void early.get(d)?.push(e.data); // buffered until onData
    if (d.readyState === 'open') opened(d);
    else d.addEventListener('open', () => opened(d));
  };
  pc.ondatachannel = (e) => !local && ready(e.channel);
  const end = (bad: boolean) => {
    if (done) return;
    done = true;
    pc.close();
    onEnd(bad);
  };
  const check = async () => {
    const stats = await pc.getStats();
    // Every transport's remote certificate must be the signed one; a browser that reports none (Firefox) fails closed.
    const certs: ({ fingerprint?: string; fingerprintAlgorithm?: string } | undefined)[] = [];
    stats.forEach((s: { type: string; remoteCertificateId?: string }) => {
      if (s.type === 'transport' && s.remoteCertificateId) certs.push(stats.get(s.remoteCertificateId));
    });
    if (!want || !certs.length || certs.some((c) => c?.fingerprintAlgorithm !== 'sha-256' || c.fingerprint?.toUpperCase() !== want)) end(true);
    else verified();
  };
  pc.ontrack = (e) => onRemote(e.streams[0] ?? new MediaStream([e.track]));
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'connected') void check().catch(() => end(true));
    else if (pc.connectionState === 'failed') end(false);
  };
  // No trickle: wait for candidates, at most 3 s, then send one SDP.
  const gathered = () =>
    new Promise<void>((r) => {
      if (pc.iceGatheringState === 'complete') return r();
      const t = setTimeout(r, 3000);
      pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && (clearTimeout(t), r()));
    });
  const remote = async (type: 'offer' | 'answer', sdp: string) => {
    want = fpOf(sdp);
    if (!want) throw new Error('bad_sdp');
    await pc.setRemoteDescription({ type, sdp });
  };
  const local_ = async () => {
    await gathered();
    return pc.localDescription!.sdp;
  };
  return {
    channel,
    async offer() {
      if (!local) ready(pc.createDataChannel('f', { ordered: true }));
      await pc.setLocalDescription(await pc.createOffer());
      return local_();
    },
    async answer(sdp) {
      await remote('offer', sdp);
      await pc.setLocalDescription(await pc.createAnswer());
      return local_();
    },
    accept: (sdp) => remote('answer', sdp),
    close() {
      done = true;
      pc.close();
    },
  };
}
