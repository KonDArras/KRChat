// P2P files over 25 MB (I49). Only sealed pieces are stored (IndexedDB, 30 days, ≤ 4 GiB per device) and
// they move device to device over a WebRTC data channel (STUN only, never TURN). A download asks the chat (`pget`); a
// device that holds the file serves it automatically, only for that chat. The hash list must match the root that MLS
// carried and each piece its hash (checked in the worker) before a piece is stored.
import { fromB64, toB64 } from '../b64.ts';
import * as K from '../kcore/client.ts';
import type { CallSig, P2pT } from '../kcore/protocol.ts';
import { CHUNK, HEADER, p2pChunks, pieceLen, sealedLen } from '../../../shared/files.ts';
import { onData, peer, type Peer } from '../call/rtc.ts';
import { onCall, sendCall, sendOut } from './sync.ts';
import { save } from './files.ts';

export const KEEP_MS = 30 * 86_400_000;
export const MAX_STORE = 4 * 1024 ** 3;
const FRAME = 64 * 1024;
const IN_FLIGHT = 8;
const SERVES = 2;
const WAIT_MS = 30_000;

type Meta = { id: string; peer: string; mid: string; s: number; n: number; hashes: Uint8Array; at: number; done: boolean };

// ---- storage ----
let dbP: Promise<IDBDatabase> | null = null;
const db = () =>
  (dbP ??= new Promise((res, rej) => {
    const r = indexedDB.open('kc-p2p', 1);
    r.onupgradeneeded = () => {
      r.result.createObjectStore('meta', { keyPath: 'id' });
      r.result.createObjectStore('pieces');
    };
    r.onsuccess = () => {
      // A reset deletes this database (K.reset): let it go.
      r.result.onversionchange = () => (r.result.close(), (dbP = null));
      res(r.result);
    };
    r.onerror = () => rej(r.error);
  }));
const req = <T>(r: IDBRequest<T>) =>
  new Promise<T>((res, rej) => {
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
const os = async (name: 'meta' | 'pieces', mode: IDBTransactionMode = 'readonly') => (await db()).transaction(name, mode).objectStore(name);
const pkey = (id: string, i: number) => `${id}:${String(i).padStart(4, '0')}`;
const metas = async () => (await req((await os('meta')).getAll())) as Meta[];
const meta = async (id: string) => (await req((await os('meta')).get(id))) as Meta | undefined;
const putMeta = async (m: Meta) => req((await os('meta', 'readwrite')).put(m));
const piece = async (id: string, i: number) => (await req((await os('pieces')).get(pkey(id, i)))) as Uint8Array | undefined;
const putPiece = async (id: string, i: number, b: Uint8Array) => req((await os('pieces', 'readwrite')).put(b, pkey(id, i)));

/** Deletes a file's pieces from this device (the delete button, expiry). */
export async function drop(id: string) {
  await req((await os('pieces', 'readwrite')).delete(IDBKeyRange.bound(`${id}:`, `${id}:￿`)));
  await req((await os('meta', 'readwrite')).delete(id));
  emit(id);
}

/** Room for `need` more bytes: this app's 4 GiB cap, and what the browser says it will still store. */
async function room(need: number) {
  const used = (await metas()).reduce((n, m) => n + sealedLen(m.s), 0);
  if (used + need > MAX_STORE) throw 'p2p_full';
  const e = await navigator.storage?.estimate?.();
  if (e?.quota !== undefined && e.quota - (e.usage ?? 0) < need * 1.1) throw 'no_space';
}

// ---- progress, for the UI ----
export type P2pState = { have: boolean; got?: number; err?: string };
const states = new Map<string, P2pState>();
const listeners = new Set<(id: string) => void>();
export const onP2p = (f: (id: string) => void) => (listeners.add(f), () => void listeners.delete(f));
const emit = (id: string, st?: P2pState) => {
  if (st) states.set(id, st);
  else states.delete(id);
  listeners.forEach((f) => f(id));
};
export async function stateOf(id: string): Promise<P2pState> {
  return states.get(id) ?? { have: !!(await meta(id))?.done };
}

// ---- sending ----
/** Seals a big file into pieces on this device and sends its manifest; it stays here, served to the chat, 30 days. */
export async function sendBig(chat: string, file: File) {
  await room(sealedLen(file.size));
  const { ref, n } = await K.p2pStart(file.size);
  const m: Meta = { id: ref, peer: chat, mid: '', s: file.size, n, hashes: new Uint8Array(), at: Date.now(), done: false };
  await putMeta(m); // first, so an interrupted seal is still swept
  for (let i = 0; i < n; i++) {
    const pt = new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer());
    await putPiece(ref, i, fromB64((await K.p2pPush(ref, toB64(pt))).piece));
    emit(ref, { have: false, got: (i + 1) / n });
  }
  const o = await K.p2pSend(ref, chat, file.name || 'file', file.type);
  await putMeta({ ...m, mid: o.mid, hashes: fromB64(o.hashes), done: true });
  emit(ref, { have: true });
  await sendOut(o);
}

// ---- receiving ----
/** Ordered responses on one channel: each request's bytes come back whole, in the order asked. */
function responses(ch: RTCDataChannel) {
  const q: { size: number; parts: Uint8Array[]; got: number; ok: (b: Uint8Array) => void; no: (e: unknown) => void; t: ReturnType<typeof setTimeout> }[] = [];
  // Anything unasked, too long or too slow ends the transfer (a holder can't keep a download hanging).
  const fail = (e: unknown) => {
    q.splice(0).forEach((x) => (clearTimeout(x.t), x.no(e)));
    ch.close();
  };
  onData(ch, (data) => {
    const head = q[0];
    if (!head || !(data instanceof ArrayBuffer)) return fail('protocol');
    head.parts.push(new Uint8Array(data));
    head.got += data.byteLength;
    if (head.got > head.size) return fail('protocol');
    if (head.got < head.size) return;
    q.shift();
    clearTimeout(head.t);
    const b = new Uint8Array(head.size);
    head.parts.reduce((o, p) => (b.set(p, o), o + p.length), 0);
    head.ok(b);
  });
  ch.onclose = () => fail('closed');
  return (ask: object, size: number) =>
    new Promise<Uint8Array>((ok, no) => {
      q.push({ size, parts: [], got: 0, ok, no, t: setTimeout(() => fail('timeout'), WAIT_MS * (q.length + 1)) });
      ch.send(JSON.stringify(ask));
    });
}

const waits = new Map<string, (s: CallSig) => void>();
const wait = (key: string) =>
  new Promise<CallSig>((ok, no) => {
    const t = setTimeout(() => (waits.delete(key), no('nobody')), WAIT_MS);
    waits.set(key, (s) => (clearTimeout(t), waits.delete(key), ok(s)));
  });
const timed = <T>(p: Promise<T>) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no('timeout'), WAIT_MS))]);

/** Downloads a big file from a device of the chat that has it (resumes: pieces already here aren't asked again). */
export async function fetchBig(chat: string, mid: string, f: P2pT, ts: number) {
  let m = await meta(f.id);
  if (m && (m.peer !== chat || (m.mid && m.mid !== mid))) throw 'conflict'; // another chat's file under the same id
  if (!m) {
    await room(sealedLen(f.s));
    // 30 days from when the file was sent, not from this download.
    m = { id: f.id, peer: chat, mid, s: f.s, n: p2pChunks(f.s), hashes: new Uint8Array(), at: Math.min(ts, Date.now()), done: false };
    await putMeta(m);
  }
  if (m.done) return;
  emit(f.id, { have: false, got: 0 });
  let p: Peer | null = null;
  try {
    const offered = wait(`o:${chat}:${f.id}`);
    await sendCall(chat, f.id, 'pget');
    const o = await offered;
    p = await peer(null, () => {}, () => {});
    await sendCall(chat, f.id, 'panswer', { sdp: await p.answer(o.sdp!), to: [o.dev] });
    const get = responses(await timed(p.channel));
    if (!m.hashes.length) {
      const h = await get({ h: 1 }, 32 * m.n);
      await K.p2pVerify(chat, mid, toB64(h), null, null);
      m = { ...m, hashes: h };
      await putMeta(m);
    }
    const hashes = toB64(m.hashes);
    const todo: number[] = [];
    for (let i = 0; i < m.n; i++) if (!(await piece(f.id, i))) todo.push(i);
    const n = m.n;
    let done = n - todo.length;
    const worker = async () => {
      for (let i = todo.shift(); i !== undefined; i = todo.shift()) {
        const b = await get({ i }, pieceLen(f.s, i));
        await K.p2pVerify(chat, mid, hashes, i, toB64(b)); // a piece that isn't its hash is never stored
        await putPiece(f.id, i, b);
        emit(f.id, { have: false, got: ++done / n });
      }
    };
    await Promise.all(Array.from({ length: IN_FLIGHT }, worker));
    await putMeta({ ...m, done: true });
    emit(f.id, { have: true });
  } catch (e) {
    emit(f.id, { have: false, err: typeof e === 'string' ? e : 'failed' });
    throw e;
  } finally {
    p?.close();
  }
}

/** Opens the pieces one at a time into a Blob (the browser keeps it out of the page's memory) and saves it. */
export async function saveBig(chat: string, mid: string, f: P2pT) {
  const m = await meta(f.id);
  const first = await piece(f.id, 0);
  if (!m?.done || m.peer !== chat || m.mid !== mid || !first) throw 'missing';
  const hashes = toB64(m.hashes);
  const header = toB64(first.subarray(0, HEADER));
  let blob = new Blob([]);
  for (let i = 0; i < p2pChunks(f.s); i++) {
    const b = await piece(f.id, i);
    if (!b) throw 'missing';
    blob = new Blob([blob, fromB64(await K.p2pOpen(chat, mid, hashes, i, header, toB64(b))) as Uint8Array<ArrayBuffer>]);
  }
  save(blob, f.n);
}

// ---- serving ----
const DAY = 86_400_000;
const lastServe = new Map<string, number>();
const sentToday = new Map<string, { day: number; n: number }>();
/**
 * Serving limits (I49): a device asks for a file at most once per 10 minutes, and a file is served at most
 * 3 × its size a day from this device. Returns this serve's byte budget, or 0 to refuse.
 */
export function serveBudget(id: string, dev: string, size: number, now = Date.now()): number {
  const k = `${id}:${dev}`;
  if (now - (lastServe.get(k) ?? -Infinity) < 600_000) return 0;
  const day = Math.floor(now / DAY);
  const t = sentToday.get(id);
  const left = 3 * size - (t?.day === day ? t.n : 0);
  if (left <= 0) return 0;
  lastServe.set(k, now);
  return Math.min(2 * size, left);
}
export const spent = (id: string, n: number, now = Date.now()) => {
  const day = Math.floor(now / DAY);
  const t = sentToday.get(id);
  sentToday.set(id, { day, n: (t?.day === day ? t.n : 0) + n });
};
/** A held file is served only while its message still exists in that chat and is under 30 days old. */
const live = async (m: Meta) => {
  if (!m.done || !m.mid || Date.now() - m.at > KEEP_MS) return false;
  try {
    await K.p2pVerify(m.peer, m.mid, toB64(m.hashes), null, null);
    return true;
  } catch {
    return false;
  }
};

let serving = 0;
async function serve(s: CallSig) {
  const m = await meta(s.c);
  if (!m || m.peer !== s.peer || serving >= SERVES || !(await live(m))) return; // only a live file, only to its own chat
  let budget = serveBudget(m.id, s.dev, sealedLen(m.s));
  if (!budget) return;
  serving++;
  let p: Peer | null = null;
  try {
    p = await peer(null, () => {}, () => {});
    const answered = wait(`a:${s.peer}:${s.c}:${s.dev}`);
    await sendCall(s.peer, s.c, 'poffer', { sdp: await p.offer(), to: [s.dev] });
    await p.accept((await answered).sdp!);
    const ch = await timed(p.channel);
    await new Promise<void>((done) => {
      const q: unknown[] = [];
      let busy = false;
      let idle = setTimeout(() => ch.close(), 60_000);
      // An absolute deadline too (1 MB/s plus 5 minutes): asking a little every minute can't hold a serve forever.
      const deadline = setTimeout(() => ch.close(), m.s / 1000 + 300_000);
      const send = async (b: Uint8Array) => {
        for (let o = 0; o < b.length; o += FRAME) {
          while (ch.bufferedAmount > 8 * FRAME) await new Promise((r) => setTimeout(r, 20));
          ch.send(b.subarray(o, o + FRAME) as Uint8Array<ArrayBuffer>);
        }
      };
      const pump = async () => {
        if (busy) return;
        busy = true;
        for (let r = q.shift(); r !== undefined; r = q.shift()) {
          const i = (r as { i?: unknown }).i;
          const b = (r as { h?: unknown }).h === 1 ? m.hashes : Number.isInteger(i) && (i as number) >= 0 && (i as number) < m.n ? await piece(m.id, i as number) : undefined;
          budget -= b?.length ?? Infinity;
          if (!b || budget < 0 || ch.readyState !== 'open') return ch.close();
          spent(m.id, b.length);
          await send(b);
        }
        busy = false;
      };
      onData(ch, (data) => {
        clearTimeout(idle);
        idle = setTimeout(() => ch.close(), 60_000);
        try {
          q.push(typeof data === 'string' && data.length < 64 ? JSON.parse(data) : null);
        } catch {
          q.push(null);
        }
        void pump().catch(() => ch.close());
      });
      ch.onclose = () => (clearTimeout(idle), clearTimeout(deadline), done());
    });
  } finally {
    serving--;
    p?.close();
  }
}

let started = false;
/** Serves held files, takes offers and answers, and sweeps files older than 30 days; once per page. */
export function startP2p() {
  if (started) return;
  started = true;
  onCall((s) => {
    if (s.k === 'pget') void serve(s).catch(() => {});
    else if (s.k === 'poffer') waits.get(`o:${s.peer}:${s.c}`)?.(s);
    else if (s.k === 'panswer') waits.get(`a:${s.peer}:${s.c}:${s.dev}`)?.(s);
  });
  const sweep = () =>
    void metas()
      .then((ms) => Promise.all(ms.map(async (m) => (Date.now() - m.at > KEEP_MS || (m.done && !(await live(m))) ? drop(m.id) : undefined))))
      .catch(() => {});
  sweep(); // expired files, and those whose message was deleted for everyone or whose chat is gone
  setInterval(sweep, 3_600_000);
}
