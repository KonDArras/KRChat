// Calls: one mesh protocol for 1:1 and groups of up to 4 accounts, signaled inside MLS (sendCall/onCall).
// ring → the answering device sends join → in each pair of devices the lower id offers to the other → leave.
import { serverNow } from '../api/http.ts';
import { onCall, sendCall } from '../chat/sync.ts';
import * as K from '../kcore/client.ts';
import type { CallSig } from '../kcore/protocol.ts';
import { media, peer, type Peer } from './rtc.ts';

export const RING_MS = 45_000;
export const MAX_ACCS = 4;
const MAX_PCS = MAX_ACCS - 1;

export type Why = 'missed' | 'declined' | 'failed' | 'security' | 'media' | 'elsewhere';
export type CallView = {
  peer: string;
  video: boolean;
  phase: 'incoming' | 'calling' | 'in' | 'full' | 'ended';
  remotes: { dev: string; stream?: MediaStream }[];
  local: MediaStream | null;
  muted: boolean;
  why?: Why;
};
type Remote = { acc: string; dev: string; pc?: Peer; offered?: boolean; stream?: MediaStream };
type Call = Omit<CallView, 'remotes'> & { c: string | null; ringer: string; known: Map<string, Remote>; timer?: ReturnType<typeof setTimeout> };

let cur: Call | null = null;
const listeners = new Set<(v: CallView | null) => void>();
const view = (): CallView | null =>
  cur && { peer: cur.peer, video: cur.video, phase: cur.phase, local: cur.local, muted: cur.muted, why: cur.why, remotes: [...cur.known.values()].filter((r) => r.pc).map((r) => ({ dev: r.dev, stream: r.stream })) };
const emit = () => listeners.forEach((f) => f(view()));
export const onCallView = (f: (v: CallView | null) => void) => (listeners.add(f), f(view()), () => void listeners.delete(f));

let meP: Promise<{ acc: string; dev: string }> | null = null;
const me = () => (meP ??= K.publicKeys().then(({ acc, dev }) => ({ acc, dev })));

const send = (k: Parameters<typeof sendCall>[2], o?: Parameters<typeof sendCall>[3]) => (cur?.c ? sendCall(cur.peer, cur.c, k, o) : Promise.resolve(null));

function end(why?: Why) {
  const c = cur;
  if (!c || c.phase === 'ended') return;
  clearTimeout(c.timer);
  for (const r of c.known.values()) r.pc?.close();
  c.local?.getTracks().forEach((t) => t.stop());
  Object.assign(c, { phase: 'ended', local: null, why });
  c.known.clear();
  emit();
  setTimeout(() => cur === c && ((cur = null), emit()), 2500);
}

/** A device of another account that rang or joined; a second device of an account already in the call is ignored. */
async function learn(s: CallSig): Promise<Remote | null> {
  const c = cur!;
  if (s.acc === (await me()).acc) return null;
  const r = c.known.get(s.dev);
  if (r) return r;
  if ([...c.known.values()].some((x) => x.acc === s.acc)) return null;
  const n = { acc: s.acc, dev: s.dev };
  c.known.set(s.dev, n);
  return n;
}

async function open(r: Remote): Promise<Peer | null> {
  const c = cur!;
  if (r.pc || !c.local || [...c.known.values()].filter((x) => x.pc).length >= MAX_PCS) return null;
  const p = await peer(
    c.local,
    (s) => cur === c && ((r.stream = s), emit()),
    (bad) => {
      if (cur !== c) return;
      if (bad) return end('security');
      c.known.delete(r.dev);
      if (![...c.known.values()].some((x) => x.pc)) end();
      else emit();
    },
  );
  if (cur !== c || c.phase !== 'in') return (p.close(), null);
  r.pc = p;
  emit();
  return p;
}

/** The lower device id offers, once both are in the call. */
async function connect(r: Remote) {
  if (cur?.phase !== 'in' || (await me()).dev > r.dev) return;
  const p = await open(r);
  if (!p) return;
  r.offered = true;
  await send('offer', { sdp: await p.offer(), to: [r.dev] });
}

async function onSig(s: CallSig) {
  const left = RING_MS - (serverNow() - s.sv);
  if (s.k === 'ring') {
    if (cur || left <= 0 || s.acc === (await me()).acc) return; // busy, the ring is over, or my own call from another device
    cur = { c: s.c, peer: s.peer, video: !!s.video, phase: 'incoming', ringer: s.dev, known: new Map(), local: null, muted: false };
    await learn(s);
    cur.timer = setTimeout(() => cur?.phase === 'incoming' && end('missed'), left);
    return emit();
  }
  const c = cur;
  if (!c || c.c !== s.c || c.peer !== s.peer || c.phase === 'ended' || c.phase === 'full') return; // this call, in its own chat
  const mine = s.acc === (await me()).acc;
  if (s.k === 'join' || s.k === 'leave') {
    if (mine) return c.phase === 'incoming' ? end('elsewhere') : undefined; // answered or declined on my other device
    if (s.k === 'leave') {
      const r = c.known.get(s.dev);
      r?.pc?.close();
      c.known.delete(s.dev);
      if (c.phase === 'incoming' && s.dev === c.ringer) return end('missed');
      if ((c.phase === 'calling' && c.known.size === 0) || (c.phase === 'in' && ![...c.known.values()].some((x) => x.pc))) return end(c.phase === 'calling' ? 'declined' : undefined);
      return emit();
    }
    const r = await learn(s);
    if (!r) return;
    if (c.phase === 'calling') {
      clearTimeout(c.timer);
      c.phase = 'in';
    }
    return connect(r);
  }
  // Offers only from a device that rang or joined, lower than mine; answers only to an offer this device sent.
  const r = c.known.get(s.dev);
  if (!r || c.phase !== 'in' || !s.sdp) return;
  if (s.k === 'offer' && !r.pc && s.dev < (await me()).dev) {
    const p = await open(r);
    if (p) await send('answer', { sdp: await p.answer(s.sdp), to: [r.dev] });
  } else if (s.k === 'answer' && r.pc && r.offered) {
    r.offered = false;
    await r.pc.accept(s.sdp);
  }
}

let started = false;
/** Listens for call messages; once per page. */
export function startCalls() {
  if (started) return;
  started = true;
  let q = Promise.resolve();
  // One at a time, in mailbox order: a join is handled before the offer that follows it.
  onCall((s) => void (q = q.then(() => onSig(s)).catch(() => end('failed'))));
}

/** Rings the chat (a tap: the browser asks for the microphone and camera now). */
export async function call(peer: string, video: boolean) {
  if (cur) return;
  const c: Call = { c: null, peer, video, phase: 'calling', ringer: '', known: new Map(), local: null, muted: false };
  cur = c;
  emit();
  try {
    c.local = await media(video);
    c.c = await sendCall(peer, null, 'ring', { video });
  } catch {
    return end(c.local ? 'failed' : 'media');
  }
  if (cur !== c) return c.local?.getTracks().forEach((t) => t.stop());
  c.timer = setTimeout(() => cur === c && c.phase === 'calling' && (void send('leave').catch(() => {}), end('missed')), RING_MS);
  emit();
}

export async function answer() {
  const c = cur;
  if (c?.phase !== 'incoming') return;
  clearTimeout(c.timer);
  if (c.known.size >= MAX_ACCS) {
    c.phase = 'full';
    return emit();
  }
  try {
    c.local = await media(c.video);
  } catch {
    void send('leave').catch(() => {});
    return end('media');
  }
  if (cur !== c) return c.local.getTracks().forEach((t) => t.stop());
  c.phase = 'in';
  emit();
  await send('join');
  for (const r of c.known.values()) await connect(r);
}

/** Decline, cancel or hang up: the others hear `leave`. */
export function hangup() {
  if (cur && cur.phase !== 'full') void send('leave').catch(() => {});
  if (cur?.phase === 'full') {
    const c = cur;
    cur = null;
    clearTimeout(c.timer);
    return emit();
  }
  end();
}

export function mute(on: boolean) {
  if (!cur?.local) return;
  cur.local.getAudioTracks().forEach((t) => (t.enabled = !on));
  cur.muted = on;
  emit();
}
