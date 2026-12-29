// Chat orchestration on the main thread: server calls and kcore worker calls, in the order I29 needs
// (process and save in the worker, then ack). Only ciphertext and opaque ids go to the server.
import type { z } from 'zod';
import { ApiError, post, serverNow } from '../api/http.ts';
import { token } from '../api/session.ts';
import * as K from '../kcore/client.ts';
import type { CallKind, CallSig, FileArg, Out, PrevArg } from '../kcore/protocol.ts';
import { previewArg, upload, type Preview } from './files.ts';
import { WS_URL } from '../hosting.ts';
import { onSocketPing, onSwPoll } from './ping.ts';
import { MeRes, OkRes } from '../../../shared/auth.ts';
import { ArcGetRes, ArcListRes, ARC_GET_MAX, ContactsMatchRes } from '../../../shared/arc.ts';
import { BlockReq, ChatCreateRes, ChatSendRes, DirGroupRes, InboxRes, INBOX_PAGE, KeysRes, MAX_ONE_TIME_KPS, Profile } from '../../../shared/chat.ts';

const api = <S extends z.ZodType>(path: string, body: unknown, schema: S) => post(`/api/account/${path}`, body, schema, token());

const listeners = new Set<(peers: string[]) => void>();
/** Called with the peers whose chats changed (new message, new or broken chat). */
export const onChats = (f: (peers: string[]) => void) => (listeners.add(f), () => void listeners.delete(f));
const notify = (peers: string[]) => listeners.forEach((f) => f(peers));
const callListeners = new Set<(s: CallSig) => void>();
/** Call messages as they arrive: fresh ones only (≤ 60 s by the server's clock, sender's clock within 60 s). */
export const onCall = (f: (s: CallSig) => void) => (callListeners.add(f), () => void callListeners.delete(f));
const fresh = (s: CallSig) => Math.abs(serverNow() - s.sv) <= 60_000 && Math.abs(s.ts - s.sv) <= 60_000;

/**
 * A call message: a ring pushes "Incoming call", `to` goes to those devices only. Never history, so no
 * markSent; a changed chat (409) just fails the call step and the caller hangs up.
 */
export async function sendCall(peer: string, c: string | null, k: CallKind, o: { video?: boolean; sdp?: string; to?: string[] } = {}) {
  const r = await K.callSend({ peer, c, k, video: o.video ?? null, sdp: o.sdp ?? null, to: o.to ?? null, ts: serverNow() });
  await api('chat/send', { grp: r.grp, kind: 'app', mid: r.mid, ct: r.ct, ...(r.ring ? { ring: true } : { quiet: true }), ...(r.to ? { to: r.to } : {}) }, ChatSendRes);
  return r.c;
}

/** Thrown when a contact's identity key differs from the pinned one (I27); the UI asks before accepting it. */
export class KeyChanged extends Error {
  constructor(readonly profile: z.infer<typeof Profile>) {
    super('key_changed');
  }
}

/** Refill when fewer than 5 one-time KeyPackages, or no last-resort one, are on the server. */
export async function ensureKeys() {
  const { keys } = await api('me', {}, MeRes);
  if (keys.count >= 5 && keys.lastResort) return;
  const r = await K.keyPackages(MAX_ONE_TIME_KPS - keys.count, !keys.lastResort);
  await api('keys/upload', r.lastResort ? { kps: r.kps, lastResort: r.lastResort } : { kps: r.kps }, KeysRes);
}

const restartable = (e: unknown) => e instanceof ApiError && (e.code === 'members_changed' || e.status === 404);

async function deliver(outs: Out[], again = true): Promise<void> {
  for (const o of outs) {
    try {
      await api('chat/send', { grp: o.grp, kind: 'app', mid: o.mid, ct: o.ct, ...(o.quiet ? { quiet: true } : {}) }, ChatSendRes);
    } catch (e) {
      // The members or their devices changed, or the group is gone: a new group, and the pending messages go again (once).
      if (again && restartable(e)) return o.room ? rekey(o.peer, false) : restart(o.peer, false);
      throw e;
    }
    await K.markSent(o.peer, o.mid);
  }
}

async function join(c: z.infer<typeof ChatCreateRes>, again = true, name?: string) {
  let r;
  const room = c.room ? { id: c.room, admins: c.admins ?? [], members: Object.fromEntries(c.members.map((m) => [m.acc, m.handle])), ...(name ? { name } : {}) } : null;
  try {
    r = await K.createChat({ grp: c.grp, members: c.members, kps: c.kps, room });
  } catch (e) {
    if (e !== 'key_changed') throw e;
    const accs = await K.changedKeys(c.members);
    const p = c.members.find((m) => accs.includes(m.acc));
    throw p ? new KeyChanged(p) : e;
  }
  // The group id is unique, so it doubles as the Welcome's send id: a retry delivers it once.
  await api('chat/send', { grp: c.grp, kind: 'welcome', mid: c.grp, ct: r.welcome }, ChatSendRes);
  notify(c.members.map((m) => m.acc));
  await deliver(r.resend, again);
}

/** A new group for a broken chat or one whose devices changed; history stays on the device. */
export async function restart(peer: string, again = true) {
  const c = await api('chat/create', { peer, restart: true }, ChatCreateRes);
  if (c.created) await join(c, again);
  else await pollOnce(); // the peer restarted it at the same moment: its Welcome is on the way
}

/** Opens (or creates) the 1:1 with an exact handle; returns the peer's account id. */
export async function startChat(handle: string): Promise<string> {
  const p = await api('dir/handle', { handle }, Profile);
  const has = async () => (await K.chats()).some((c) => c.peer === p.acc);
  const c = await api('chat/create', { peer: p.acc, restart: false }, ChatCreateRes);
  if (c.created) await join(c);
  else if (!(await has())) {
    await pollOnce(); // the peer may have just started it: its Welcome is in our inbox
    if (!(await has())) await restart(p.acc);
  }
  return p.acc;
}

/**
 * A new group for a room: after an edit, when a send found its members or devices changed, or (`broken`) when
 * this device can't read the current one. The server answers with the current group when nothing changed.
 */
export async function rekey(room: string, again = true, broken = false) {
  const c = (await K.chats()).find((x) => x.peer === room);
  if (!c) return;
  let r;
  try {
    r = await api('group/rekey', broken ? { room, broken } : { room }, ChatCreateRes);
  } catch (e) {
    // Removed (404), or the last one left (409 alone): the chat stays readable but can't send.
    if (e instanceof ApiError && (e.status === 404 || e.code === 'alone')) {
      await K.setChat(room, { gone: true });
      notify([room]);
      return;
    }
    throw e;
  }
  if (r.created) await join(r, again);
  else await pollOnce(); // someone else rekeyed at the same moment: their Welcome is on the way
}

/** A new group with these handles (resolved exactly, like a 1:1); returns its room id. */
export async function createGroup(name: string, handles: string[]): Promise<string> {
  const accs = [];
  for (const handle of handles) accs.push((await api('dir/handle', { handle }, Profile)).acc);
  const c = await api('group/create', { accs }, ChatCreateRes);
  await join(c, true, name);
  return c.room!;
}

/** Admins: add handles, remove accounts, make members admins; then a new group so the change takes effect at once. */
export async function editGroup(room: string, e: { add?: string[]; remove?: string[]; admins?: string[] }) {
  const add = [];
  for (const handle of e.add ?? []) add.push((await api('dir/handle', { handle }, Profile)).acc);
  await api('group/edit', { room, add, remove: e.remove ?? [], admins: e.admins ?? [] }, OkRes);
  await rekey(room);
  notify([room]);
}

export async function leaveGroup(room: string) {
  await api('group/leave', { room }, OkRes);
  await K.setChat(room, { gone: true });
  notify([room]);
}

/** Blocking is per account: the server stops their 1:1 messages and new chats or groups with you. */
export async function block(peer: string, on: boolean) {
  await api('block', { acc: peer, on } satisfies z.infer<typeof BlockReq>, OkRes);
  await K.setChat(peer, { blocked: on });
  notify([peer]);
}

/** A message the worker already made (a P2P file's manifest): shown, then delivered. */
export async function sendOut(o: Out) {
  notify([o.peer]);
  try {
    await deliver([o]);
  } finally {
    notify([o.peer]);
  }
}

async function act(o: Out) {
  notify([o.peer]);
  await deliver([o]);
}
export const react = async (peer: string, mid: string, e: string) => act(await K.react(peer, mid, e));
export const unsend = async (peer: string, mid: string) => act(await K.unsend(peer, mid));
export const rename = async (peer: string, name: string) => act(await K.rename(peer, name));
/** Read receipts for what is on screen (1:1 only); a failure just means the ticks come later. */
export async function markRead(peer: string) {
  const o = await K.read(peer);
  if (o) await deliver([o]).catch(() => {});
}

export type Picked = { bytes: Uint8Array; n: string; m: string; w: number | null; h: number | null };
/** Seals and uploads a message's file and preview image. Nothing is saved yet: a failure loses nothing. */
export async function attach(peer: string, file: Picked | null, prev: Preview | null, onProgress?: (done: number) => void): Promise<{ f: FileArg | null; p: PrevArg | null }> {
  const f = file ? { ...(await upload(peer, file.bytes, onProgress)), n: file.n, m: file.m, w: file.w, h: file.h } : null;
  return { f, p: prev ? await previewArg(peer, prev) : null };
}

/** A message: text, optionally a file and a link preview from attach(). Returns the send id. */
export async function send(peer: string, text: string, re: string | null = null, f: FileArg | null = null, p: PrevArg | null = null) {
  const o = await K.sendText(peer, text, re, f, p);
  notify([peer]);
  try {
    await deliver([o]);
  } finally {
    notify([peer]);
  }
  return o.mid;
}

/** Messages still marked pending (the app closed, or the network failed) go out again with the same send id. */
export async function flush(peer: string) {
  const h = await K.history(peer);
  if (h.pending.length) {
    await deliver(h.pending);
    notify([peer]);
  }
}

// ---- history bundles ----
let arcBusy: Promise<void> | null = null;
let arcAgain = false; // a call came while a run was busy: one more run follows
let arcDevs = false; // some caller asked for the device check; kept until a run has done it
/**
 * Pulls the history once per index (a recovered or linked device, or wiped records), posts sealed epoch keys and
 * uploads the changed bundles. `devices`: also check whether a device left, so the archive epoch rotates (after a
 * removal, and at start). Calls during a run are coalesced into one more run. Failures wait for the next run.
 */
export function syncArchive(devices = false): Promise<void> {
  arcDevs ||= devices;
  arcAgain = true;
  return (arcBusy ??= (async () => {
    try {
      while (arcAgain) {
        arcAgain = false;
        await arcRun();
      }
    } finally {
      arcBusy = null;
    }
  })());
}

async function arcRun(): Promise<void> {
  const want = arcDevs;
  arcDevs = false;
  let devs: string[] | null = null;
  try {
    if (want) devs = (await api('me', {}, MeRes)).devices.map((d) => d.dev);
  } catch (e) {
    arcDevs = true; // the device check still has to happen
    throw e;
  }
  let s = await K.arcSeal(devs);
  if (!s.restored) {
    await restoreArchive();
    s = await K.arcSeal(null);
  }
  const arks: string[] = [];
  for (const ark of s.arks) {
    try {
      await api('arc/key', { ark }, OkRes);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'bad_epoch') {
        arks.push(ark); // the server's epochs moved on without this one: recovery won't open it, devices still do
        continue;
      }
      if (!(e instanceof ApiError && e.code === 'epoch_taken')) throw e;
      // Another device took this epoch with another key: rotate again and seal the bundles anew.
      await K.arcDone([], [...arks, ark], true);
      arcAgain = true;
      return;
    }
    arks.push(ark);
  }
  const refs: string[] = [];
  for (const b of s.bundles) {
    try {
      await api('arc/put', { chat: b.chat, day: b.day, ct: b.ct }, OkRes);
    } catch (e) {
      if (!(e instanceof ApiError && e.code === 'bad_day')) break; // the server's day moved on: dropped
    }
    refs.push(b.ref);
  }
  if (refs.length || arks.length) await K.arcDone(refs, arks);
}

async function restoreArchive() {
  let todo = [...(await api('arc/list', {}, ArcListRes)).items].sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));
  while (todo.length) {
    const r = await api('arc/get', { items: todo.slice(0, ARC_GET_MAX) }, ArcGetRes);
    notify((await K.arcRestore(r.items, false)).changed);
    todo = [...r.rest, ...todo.slice(ARC_GET_MAX)];
  }
  await K.arcRestore([], true);
}

/** Friends from the address book: emails are hashed in the worker, matched on the server. */
export async function markContacts(emails: string[]) {
  const uniq = [...new Set(emails.map((e) => e.trim().toLowerCase()).filter((e) => e.includes('@') && e.length <= 254))].slice(0, 500);
  if (!uniq.length) return [];
  const hashes = await K.hashEmails(uniq);
  return (await post('/api/auth/contacts/match', { hashes }, ContactsMatchRes, token())).matches;
}

let inflight: Promise<number> | null = null;
/** One inbox page: process and save in the worker, then ack (I29). Returns how many rows came. */
export function pollOnce(): Promise<number> {
  return (inflight ??= (async () => {
    try {
      const { items } = await api('inbox', {}, InboxRes);
      if (!items.length) return 0;
      const dirs: Record<string, z.infer<typeof DirGroupRes>> = {};
      for (const grp of new Set(items.filter((i) => i.kind === 'welcome').map((i) => i.grp))) {
        try {
          dirs[grp] = await api('dir/group', { grp }, DirGroupRes);
        } catch (e) {
          if (!(e instanceof ApiError && e.status === 404)) throw e; // gone already: the worker skips it
        }
      }
      const r = await K.receive({ items, dirs });
      await api('ack', { ids: r.acks }, OkRes);
      notify(r.changed);
      for (const s of r.calls) if (fresh(s)) callListeners.forEach((f) => f(s));
      if (r.resend.length) await deliver(r.resend).catch(() => {}); // receipts and resends: the next poll or open retries
      if (Object.keys(dirs).length) await ensureKeys(); // a Welcome used one of our KeyPackages
      return items.length;
    } finally {
      inflight = null;
    }
  })());
}

/**
 * Polls while the page is visible, in one tab only (a held `navigator.locks` lock), with backoff on errors and an
 * immediate poll when the page becomes visible (I29). With the WebSocket open, a {"t":"mail"} frame
 * polls at once and the timer is only a 60 s safety net; without it, every 10 s. The socket closes when the page is
 * hidden, so the server sends a push instead. A push that arrives while open also polls (the service worker says so).
 */
export function startPolling(): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let delay = 10_000;
  let release = () => {};
  let ws: WebSocket | null = null;
  let wsRetry = 1_000;
  const idle = () => (ws?.readyState === WebSocket.OPEN ? 60_000 : 10_000);
  const tick = async () => {
    clearTimeout(timer);
    if (stopped) return;
    if (document.visibilityState === 'visible' && token()) {
      try {
        delay = (await pollOnce()) >= INBOX_PAGE ? 0 : idle();
      } catch {
        delay = Math.min(delay * 2, 300_000);
      }
    }
    if (!stopped) timer = setTimeout(() => void tick(), delay);
  };
  const connect = () => {
    const t = token();
    if (!WS_URL || ws || stopped || !t || document.visibilityState !== 'visible') return;
    const s = new WebSocket(WS_URL, ['kc', t]);
    ws = s;
    s.onopen = () => (wsRetry = 1_000);
    onSocketPing(s, () => void tick());
    s.onclose = () => {
      if (ws !== s) return;
      ws = null;
      wsRetry = Math.min(wsRetry * 2, 300_000);
      setTimeout(connect, wsRetry);
    };
  };
  let lastHide = 0;
  const onVisible = () => {
    if (document.visibilityState === 'visible') {
      connect();
      void tick();
    } else {
      // Upload what changed while the app goes to the background, at most every 15 minutes.
      if (Date.now() - lastHide > 900_000) {
        lastHide = Date.now();
        void syncArchive().catch(() => {});
      }
      const s = ws;
      ws = null;
      s?.close();
    }
  };
  let offSw = () => {};
  let arcTimer: ReturnType<typeof setInterval> | undefined;
  void navigator.locks.request('kc-poller', () => {
    if (stopped) return Promise.resolve();
    document.addEventListener('visibilitychange', onVisible);
    offSw = onSwPoll(() => void tick());
    void ensureKeys().catch(() => {});
    void syncArchive(true).catch(() => {}); // restores a new device's history; rotates after a removal
    arcTimer = setInterval(() => void syncArchive().catch(() => {}), 3_600_000);
    connect();
    void tick();
    return new Promise<void>((r) => (release = r));
  });
  return () => {
    stopped = true;
    clearTimeout(timer);
    clearInterval(arcTimer);
    document.removeEventListener('visibilitychange', onVisible);
    offSw();
    const s = ws;
    ws = null;
    s?.close();
    release();
  };
}
