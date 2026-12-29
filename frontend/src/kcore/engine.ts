// kcore state engine (I3, I19). No wasm, no crypto globals: everything arrives through deps so tests can fake it.
import { fromB64, toB64 } from '../b64.ts';
import { z } from 'zod';
import { Fid, fidSize, MAX_FILE, MAX_P2P, CHUNK, p2pChunks, sealedLen } from '../../../shared/files.ts';
import { MAX_EMOJI, MAX_NAME, MAX_SDP, MAX_TEXT, type CallSig, type ChatT, type FileArg, type FileT, type P2pT, type PrevT, type ErrCode, type MsgT, type Out, type ProfileT, type Pub, type RoomT, type Req, type Res, type Results } from './protocol.ts';

type Bytes = Uint8Array;
interface Freeable {
  free(): void;
}
export interface KClient extends Freeable {
  export_state(): { blob: Bytes; take_key(): Bytes } & Freeable;
  public_keys(): { identity_pk: Bytes; device_pk: Bytes; mls_pk: Bytes; device_cert: Bytes } & Freeable;
  sign_session(nonce: Bytes): Bytes;
  key_package(lastResort: boolean): Bytes;
  create_group(grp: Bytes): void;
  add_members(grp: Bytes, kps: Bytes, devices: Bytes): { welcome: Bytes } & Freeable;
  process_welcome(welcome: Bytes, grp: Bytes, devices: Bytes): void;
  encrypt(grp: Bytes, plaintext: Bytes): Bytes;
  process_message(ct: Bytes, grp: Bytes): { group_id: Bytes; sender_acc: Bytes; sender_dev: Bytes; plaintext: Bytes } & Freeable;
  drop_group(grp: Bytes): void;
  seal_cache(id: Bytes, plaintext: Bytes): Bytes;
  open_cache(id: Bytes, blob: Bytes): Bytes;
  members(grp: Bytes): Bytes;
  arc_rotate(): Bytes;
  seal_bundle(chat: Bytes, day: number, plaintext: Bytes): Bytes;
  open_bundle(chat: Bytes, day: number, blob: Bytes): Bytes;
  link_approve(words: string, dev: Bytes, epk: Bytes, devicePk: Bytes, mlsPk: Bytes, msgA: Bytes): { identity_pk: Bytes; msg_b: Bytes; sealed: Bytes } & Freeable;
  can_link(): boolean;
}
/** A link in progress on the new device: its keys and SPAKE2 state live in WASM memory until `finish`. */
export interface KLinkPending extends Freeable {
  take_words(): string;
  finish(acc: Bytes, dev: Bytes, identityPk: Bytes, msgB: Bytes, sealed: Bytes): KClient;
  readonly nameplate: number;
  readonly poll: Bytes;
  readonly epk: Bytes;
  readonly device_pk: Bytes;
  readonly mls_pk: Bytes;
  readonly msg_a: Bytes;
}
export interface KNewAccount extends Freeable {
  take_client(): KClient;
  take_words(): string;
  readonly backup: Bytes;
  readonly backup_id: Bytes;
  readonly backup_auth: Bytes;
}
export interface KClientStatic {
  create_account(acc: Bytes, dev: Bytes): KNewAccount;
  import_state(key: Bytes, blob: Bytes, acc: Bytes, dev: Bytes): KClient;
  restore_account(words: string, backup: Bytes, arks: Bytes, acc: Bytes, dev: Bytes): KClient;
}
export interface Deps {
  idb: IDBFactory;
  subtle: SubtleCrypto;
  randomIv(): Uint8Array;
  randomId(): Uint8Array;
  locks: { request<T>(name: string, fn: () => Promise<T>): Promise<T> };
  Client: KClientStatic;
  recoveryProof(words: string): { backup_id: Bytes; backup_auth: Bytes } & Freeable;
  linkStart(): KLinkPending;
  linkLookup(words: string): number;
  /** Attachments: a new file key and the padded, sealed file; and opening one with a key from MLS. */
  sealFile(data: Bytes): { take_ct(): Bytes; take_key(): Bytes } & Freeable;
  openFile(key: Bytes, ct: Bytes): Bytes;
  /** P2P files: sealed a chunk at a time, opened a piece at a time; SHA-256 for their hashes. */
  fileSealer(len: number): { key(): Bytes; chunks(): number; push(pt: Bytes): Bytes } & Freeable;
  openPiece(key: Bytes, header: Bytes, i: number, n: number, piece: Bytes): Bytes;
  sha256(data: Bytes): Bytes;
  /** The safety number of two accounts and their identity keys. */
  safetyNumber(accA: Bytes, ikA: Bytes, accB: Bytes, ikB: Bytes): string;
}

// acc and dev are base64url strings (16 bytes each).
interface StateRec {
  v: 2;
  counter: number;
  acc: string;
  dev: string;
  iv: Uint8Array;
  wrappedKey: Uint8Array;
  blob: Uint8Array;
}

export const REC = 'kc-state-v2';
/** Sealed by kcore (I30): the chat index (pins, processed ids, chats) and one history record per chat. */
export const INDEX = 'kc-index';
/** The account that wrote the index, in clear (the state record holds it in clear too): only another account's index heals. */
export const OWNER = 'kc-owner';
export const hist = (peer: string) => `kc-h:${peer}`;
const INDEX_ID = new Uint8Array(16); // the index's "chat id" in the seal AAD
const SEEN = 500;
const MAX_JSON = 12_288;

type Chat = Omit<ChatT, 'peer'>;
/**
 * `ct`: the ciphertext of a pending message; `rd`: a read receipt for it went out (or my other device sent one);
 * `ed`: when it last changed after arriving (the change goes in that day's bundle, without the text);
 * `sv`: when the server took it (the mailbox id's time): its text is archived only in that day's bundle, so a late
 * delivery never outlives the server's 30 days (I4).
 */
type Msg = Omit<MsgT, 'file' | 'prev' | 'p2p'> & { ct?: string; rd?: boolean; ed?: number; sv?: number; f?: FileP; p?: PrevP; pf?: PfP };
/**
 * History bundles: `dirty` chat/day keys to upload, sealed epoch keys not yet on the server, the device set
 * the current epoch was made with, and whether this index has pulled the history from the server.
 */
type Arc = { restored?: true; devs?: string[]; arks: string[]; dirty: string[] };
// `ver`: the identity key the user marked as verified per account; verified only while it equals the pin.
type Index = { v: 1; pins: Record<string, string>; ver?: Record<string, string>; seen: string[]; chats: Record<string, Chat>; arc?: Arc };
type Hist = { v: 1; msgs: Msg[] };
const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder('utf-8', { fatal: true });

/** kcore device records: acc ‖ dev ‖ identity_pk ‖ device_pk ‖ mls_pk ‖ cert for every device of every member (I27). */
function records(ms: ProfileT[]): Uint8Array {
  const parts = ms.flatMap((m) => m.devices.flatMap((d) => [m.acc, d.dev, m.identityPk, d.devicePk, d.mlsPk, d.deviceCert].map(fromB64)));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((o, p) => (out.set(p, o), o + p.length), 0);
  return out;
}

/** KeyPackages as `u32 BE length ‖ bytes` records (lib.rs unpack). */
function pack(kps: string[]): Uint8Array {
  const bs = kps.map(fromB64);
  const out = new Uint8Array(bs.reduce((n, b) => n + 4 + b.length, 0));
  let o = 0;
  for (const b of bs) {
    new DataView(out.buffer).setUint32(o, b.length);
    out.set(b, o + 4);
    o += 4 + b.length;
  }
  return out;
}
/** Control, format (bidi, zero-width; ZWJ kept for emoji) and line-separator characters out, and no leading '@' (a group can't pose as a 1:1). */
export const cleanName = (s: string) => s.replace(/(?!\u200d)[\p{Cc}\p{Cf}\u2028\u2029]/gu, '').trim().replace(/^@+/, '').trim();
/** A reaction is empty (taken back) or starts with an emoji, with no control or bidi characters. */
export const emojiOk = (e: string) => e === '' || (/^\p{Extended_Pictographic}/u.test(e) && !/[\p{Cc}\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/u.test(e));

const PId = z.string().regex(/^[A-Za-z0-9_-]{22}$/);
const Ts = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
/** A file name shown to people: no control, format (bidi) or separator characters, no path or reserved characters. */
export const cleanFileName = (s: string) => s.replace(/[\p{Cc}\p{Cf}\u2028\u2029/\\:*?"<>|]/gu, '').trim().slice(0, 120) || 'file';
/** Preview text: control, format (bidi) and separator characters out (the unfurl Lambda strips them too, I41). */
export const cleanText = (s: string, max: number) => s.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
/** Only http(s) links are ever kept or opened (I41). */
export const httpUrl = (u: string) => {
  try {
    const x = new URL(u);
    return x.protocol === 'https:' || x.protocol === 'http:';
  } catch {
    return false;
  }
};
const Dim = z.number().int().min(1).max(16_384);
/** A file inside MLS: the server's id, the file key (message content; never past reply(), I2), name, type, true size. */
const FileP = z
  .object({ id: Fid, key: z.string().regex(/^[A-Za-z0-9_-]{43}$/), n: z.string().max(120), m: z.string().max(80), s: z.number().int().min(0).max(MAX_FILE), w: Dim.optional(), h: Dim.optional() })
  .strict();
/** The call and P2P messages that carry an SDP, sent to one device. */
const sdpKind = (k: string) => k === 'offer' || k === 'answer' || k === 'poffer' || k === 'panswer';
const B43S = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
/** A P2P file's manifest inside MLS: its id, key, name, type, true size and the root of its piece hashes. */
const PfP = z.object({ id: PId, key: B43S, n: z.string().max(120), m: z.string().max(80), s: z.number().int().min(MAX_FILE + 1).max(MAX_P2P), root: B43S }).strict();
type PfP = z.infer<typeof PfP>;
const PrevP = z.object({ u: z.string().max(1000).refine(httpUrl), t: z.string().max(200), d: z.string().max(300).optional(), s: z.string().max(60).optional(), i: FileP.optional() }).strict();
type FileP = z.infer<typeof FileP>;
type PrevP = z.infer<typeof PrevP>;
/**
 * The payload inside MLS. v1 is plain text; v2 adds replies, the group name, reactions,
 * delete-for-everyone and receipts. Anything else (or a field too many) is skipped, not trusted.
 */
const Payload = z.union([
  z.object({ v: z.literal(1), text: z.string().max(MAX_TEXT), ts: Ts }).strict(),
  z.discriminatedUnion('t', [
    z.object({ v: z.literal(2), t: z.literal('msg'), id: PId, text: z.string().max(MAX_TEXT), ts: Ts, re: PId.optional(), f: FileP.optional(), p: PrevP.optional(), pf: PfP.optional() }).strict(),
    z.object({ v: z.literal(2), t: z.literal('meta'), name: z.string().min(1).max(MAX_NAME) }).strict(),
    z.object({ v: z.literal(2), t: z.literal('react'), id: PId, e: z.string().max(MAX_EMOJI).refine(emojiOk) }).strict(),
    z.object({ v: z.literal(2), t: z.literal('del'), id: PId }).strict(),
    z.object({ v: z.literal(2), t: z.literal('rcpt'), ids: z.array(PId).min(1).max(50), s: z.enum(['d', 'r']) }).strict(),
    // Video only on a ring, an SDP exactly on an offer or answer.
    z
      .object({
        v: z.literal(2),
        t: z.literal('call'),
        c: PId,
        k: z.enum(['ring', 'join', 'offer', 'answer', 'leave', 'pget', 'poffer', 'panswer']),
        ts: Ts,
        video: z.boolean().optional(),
        sdp: z.string().min(1).max(MAX_SDP).optional(),
        to: z.array(PId).min(1).max(3).optional(), // inside MLS too, so the server can't redirect an offer
      })
      .strict()
      .refine((p) => sdpKind(p.k) === (p.sdp !== undefined) && sdpKind(p.k) === (p.to !== undefined) && (p.k === 'ring' || p.video === undefined)),
  ]),
]);
type P = z.infer<typeof Payload>;
type P2 = Exclude<P, { v: 1 }> extends infer U ? (U extends unknown ? Omit<U, 'v'> : never) : never;
const enc = (p: P2) => utf8.encode(JSON.stringify({ v: 2, ...p }));
const msgPayload = (m: Msg): P2 => ({ t: 'msg', id: m.mid, text: m.text, ts: m.ts, ...(m.re ? { re: m.re } : {}), ...(m.f ? { f: m.f } : {}), ...(m.p ? { p: m.p } : {}), ...(m.pf ? { pf: m.pf } : {}) });
/** What the UI sees of a file: never its key. */
const fileView = (f: FileP): FileT => ({ id: f.id, n: f.n, m: f.m, s: f.s, ...(f.w ? { w: f.w } : {}), ...(f.h ? { h: f.h } : {}) });
const prevView = (p: PrevP): PrevT => ({ u: p.u, t: p.t, ...(p.d ? { d: p.d } : {}), ...(p.s ? { s: p.s } : {}), ...(p.i ? { img: fileView(p.i) } : {}) });
/** A received file or preview, with its names cleaned; a preview whose link isn't http(s) was already refused. */
const cleanFile = (f: FileP): FileP => ({ ...f, n: cleanFileName(f.n), m: cleanText(f.m, 80) });
/**
 * A file's stated size must be the one its ciphertext has (the fid carries the size the server signed the upload for):
 * a sender can't call a 25 MiB file 1 byte so that every receiver auto-downloads it.
 */
const sizeOk = (f: FileP) => fidSize(f.id) === sealedLen(f.s);
const cleanPrev = (p: PrevP): PrevP => ({
  u: p.u,
  t: cleanText(p.t, 200),
  ...(p.d ? { d: cleanText(p.d, 300) } : {}),
  ...(p.s ? { s: cleanText(p.s, 60) } : {}),
  ...(p.i ? { i: cleanFile(p.i) } : {}),
});
/** A chat list line for a message: its text, or the file's name. */
const lineOf = (m: Pick<Msg, 'text' | 'f' | 'pf'>) => m.text || (m.f ?? m.pf ? `📎 ${(m.f ?? m.pf)!.n}` : '');
const p2pView = (f: PfP): P2pT => ({ id: f.id, n: f.n, m: f.m, s: f.s });

function parsePayload(b: Uint8Array): P | null {
  try {
    const r = Payload.safeParse(JSON.parse(fromUtf8.decode(b)));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}
/** yyyymmdd of a time's UTC day (the server checks bundle days against its own clock). */
export const utcDay = (t: number) => new Date(t).toISOString().slice(0, 10).replaceAll('-', '');
/** A sealed bundle is at most 384 KiB (shared/arc.ts MAX_BUNDLE); kcore adds 45 bytes. */
const MAX_BUNDLE_JSON = 384 * 1024 - 64;
const St = z.enum(['pending', 'sent', 'delivered', 'read', 'in', 'failed']);
const Reacts = z.record(z.string().max(22), z.string().max(MAX_EMOJI));
const BMsg = z
  .object({
    mid: z.string().max(22),
    mine: z.boolean(),
    from: z.string().max(22).optional(),
    text: z.string().max(MAX_TEXT),
    ts: Ts,
    at: Ts,
    sv: Ts.optional(), // the server's day pins where the text is archived, after a restore too (I4)
    st: St,
    re: z.string().max(22).optional(),
    reacts: Reacts.optional(),
    del: z.boolean().optional(),
    f: FileP.optional(),
    p: PrevP.optional(),
    pf: PfP.optional(),
  })
  .strict();
/** A bundle's plaintext: the day's messages in full, and that day's changes to older ones without their text. */
const Bundle = z
  .object({
    v: z.literal(1),
    chat: z
      .object({
        handle: z.string().max(MAX_NAME),
        grp: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
        room: z
          .object({ id: z.string().max(22), admins: z.array(z.string().max(22)).max(100), members: z.record(z.string().max(22), z.string().max(20)) })
          .strict()
          .optional(),
      })
      .strict(),
    msgs: z.array(BMsg).max(20_000),
    ed: z.array(z.object({ mid: z.string().max(22), st: St, del: z.boolean().optional(), reacts: Reacts.optional() }).strict()).max(20_000),
  })
  .strict();
type BundleP = z.infer<typeof Bundle>;

/** Bidi controls and line breaks out of group names (they render as text, I14, but must not reorder the header). */
const RANK = { pending: 0, sent: 1, delivered: 2, read: 3, in: -1, failed: 9 } as const; // failed: never ticks
const OLD_REC = 'state'; // step-2 placeholder identity

/** Records written in the same transaction as the state (I29); null deletes. */
type Extra = Record<string, Uint8Array | null>;

class EngineError extends Error {
  constructor(readonly code: ErrCode) {
    super(code);
  }
}

// AAD of the K wrap: versioned label ‖ account_id ‖ device_id.
export const STATE_AAD = new TextEncoder().encode('kara/wrap/v1/state');
export const wrapAad = (acc: Bytes, dev: Bytes): Uint8Array<ArrayBuffer> => {
  const a = new Uint8Array(STATE_AAD.length + acc.length + dev.length);
  a.set(STATE_AAD);
  a.set(acc, STATE_AAD.length);
  a.set(dev, STATE_AAD.length + acc.length);
  return a;
};
const bytes = (u: Uint8Array) => u as Uint8Array<ArrayBuffer>;
const ID = /^[A-Za-z0-9_-]{22}$/;

// The wrap key must be exactly: non-extractable AES-GCM-256 with encrypt+decrypt (I3).
function soundKey(k: unknown): k is CryptoKey {
  return (
    k instanceof CryptoKey &&
    k.algorithm.name === 'AES-GCM' &&
    (k.algorithm as AesKeyAlgorithm).length === 256 &&
    k.extractable === false &&
    k.usages.includes('encrypt') &&
    k.usages.includes('decrypt')
  );
}

function isState(x: unknown): x is StateRec {
  const s = x as Partial<StateRec> | undefined;
  return (
    !!s &&
    s.v === 2 &&
    Number.isSafeInteger(s.counter) &&
    typeof s.acc === 'string' &&
    ID.test(s.acc) &&
    typeof s.dev === 'string' &&
    ID.test(s.dev) &&
    s.iv instanceof Uint8Array &&
    s.wrappedKey instanceof Uint8Array &&
    s.blob instanceof Uint8Array
  );
}

// kcore throws JsError(code); only the known codes pass through, everything else is internal.
function kcoreCode(e: unknown): ErrCode {
  const m = (e as { message?: unknown } | null)?.message;
  return m === 'bad_code' || m === 'decrypt_failed' || m === 'bad_input' || m === 'policy' ? m : 'internal';
}

function pubOf(c: KClient): Pub {
  const p = c.public_keys();
  try {
    return { identityPk: toB64(p.identity_pk), devicePk: toB64(p.device_pk), mlsPk: toB64(p.mls_pk), deviceCert: toB64(p.device_cert) };
  } finally {
    p.free();
  }
}

export function createEngine(deps: Deps) {
  const { subtle, locks, Client } = deps;
  let db: Promise<IDBDatabase> | null = null;
  let failed = false; // sticky: after restore_failed no command touches the stored state (until reset)
  let linking: KLinkPending | null = null; // a second-device link in progress (worker memory only)
  const k0 = <T,>(f: () => T): T => {
    try {
      return f();
    } catch (e) {
      throw new EngineError(kcoreCode(e));
    }
  };

  const openDb = (): Promise<IDBDatabase> =>
    (db ??= new Promise<IDBDatabase>((res, rej) => {
      const r = deps.idb.open('karachat', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onblocked = () => rej(new EngineError('internal')); // do not hold the lock forever
      r.onsuccess = () => {
        const d = r.result;
        d.onclose = d.onversionchange = () => {
          d.close();
          db = null; // next command reopens
        };
        res(d);
      };
      r.onerror = () => rej(new EngineError('internal'));
    }).catch((e) => {
      db = null;
      throw e;
    }));

  // transaction() throws InvalidStateError on a closed connection (iOS may kill it): reopen once.
  async function begin(mode: IDBTransactionMode): Promise<IDBTransaction> {
    try {
      return (await openDb()).transaction('kv', mode);
    } catch (e) {
      if ((e as { name?: string }).name !== 'InvalidStateError') throw e;
      db = null;
      return (await openDb()).transaction('kv', mode);
    }
  }

  async function read(): Promise<{ wrapKey: unknown; state: unknown }> {
    const t = await begin('readonly');
    return new Promise((res, rej) => {
      const store = t.objectStore('kv');
      const k = store.get('wrapKey');
      const s = store.get(REC);
      s.onsuccess = () => res({ wrapKey: k.result, state: s.result });
      s.onerror = () => rej(new EngineError('internal'));
    });
  }

  async function getRaw(key: string): Promise<unknown> {
    const t = await begin('readonly');
    return new Promise((res, rej) => {
      const r = t.objectStore('kv').get(key);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(new EngineError('internal'));
    });
  }

  async function allKeys(): Promise<string[]> {
    const t = await begin('readonly');
    return new Promise((res, rej) => {
      const r = t.objectStore('kv').getAllKeys();
      r.onsuccess = () => res(r.result.map(String));
      r.onerror = () => rej(new EngineError('internal'));
    });
  }

  async function del(keys: string[]): Promise<void> {
    const tx = await begin('readwrite');
    return new Promise((res, rej) => {
      for (const k of keys) tx.objectStore('kv').delete(k);
      tx.oncomplete = () => res();
      tx.onabort = () => rej(new EngineError('persist_failed'));
    });
  }

  // One readwrite tx: the stored counter must still equal what this command loaded, else abort.
  async function write(loaded: number, rec: StateRec, newKey: CryptoKey | null, extra: Extra = {}): Promise<void> {
    const tx = await begin('readwrite');
    return new Promise((res, rej) => {
      let stale = false;
      const store = tx.objectStore('kv');
      tx.oncomplete = () => res();
      tx.onabort = () => rej(new EngineError(stale ? 'stale_state' : 'persist_failed'));
      const cur = store.get(REC);
      cur.onsuccess = () => {
        const c = (cur.result as StateRec | undefined)?.counter ?? 0;
        if (c !== loaded) {
          stale = true;
          tx.abort();
          return;
        }
        if (newKey) store.put(newKey, 'wrapKey');
        store.put(rec, REC);
        for (const [k, v] of Object.entries(extra)) if (v === null) store.delete(k);
        else store.put(v, k);
      };
    });
  }

  // Export, wrap K under the AAD bound to acc‖dev, and save. Resolves only once the tx committed (I19).
  async function persist(client: KClient, loaded: number, wk: CryptoKey, newKey: CryptoKey | null, acc: string, dev: string, extra?: Extra) {
    const exp = client.export_state();
    let K: Uint8Array | null = null;
    try {
      K = exp.take_key();
      const iv = deps.randomIv();
      const additionalData = wrapAad(fromB64(acc), fromB64(dev));
      const wrapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: bytes(iv), additionalData }, wk, bytes(K)));
      await write(loaded, { v: 2, counter: loaded + 1, acc, dev, iv, wrappedKey: wrapped, blob: exp.blob }, newKey, extra);
    } finally {
      K?.fill(0);
      exp.free();
    }
    return loaded + 1;
  }

  const newWrapKey = () => subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

  /** Keys of sealed files waiting for the message that names them: worker memory only, never stored or posted. */
  const sealedFiles = new Map<string, { key: string; s: number }>();
  const p2pSealers = new Map<string, { sealer: ReturnType<Deps['fileSealer']>; s: number; hashes: Uint8Array[] }>();
  const joined = (hs: Uint8Array[]) => {
    const all = new Uint8Array(32 * hs.length);
    hs.forEach((h, i) => all.set(h, 32 * i));
    return all;
  };

  async function result(req: Req): Promise<Results[Req['cmd']]> {
    if (req.cmd === 'reset') {
      await del([REC, OLD_REC, 'wrapKey']);
      failed = false;
      return { done: true };
    }
    if (req.cmd === 'recoveryProof') {
      // Needs no stored state; the code never touches IndexedDB.
      let p;
      try {
        p = deps.recoveryProof(req.words);
      } catch (e) {
        throw new EngineError(kcoreCode(e));
      }
      try {
        return { backupId: toB64(p.backup_id), backupAuth: toB64(p.backup_auth) };
      } finally {
        p.free();
      }
    }
    if (req.cmd === 'hashEmails') {
      // Contact matching: SHA-256 of the trimmed, lowercased address; the server HMACs it.
      const hashes: string[] = [];
      for (const e of req.emails) hashes.push(toB64(new Uint8Array(await subtle.digest('SHA-256', bytes(utf8.encode(e.trim().toLowerCase()))))));
      return { hashes };
    }
    if (req.cmd === 'fileSeal') {
      const data = fromB64(req.data);
      if (data.length > MAX_FILE) throw new EngineError('bad_input');
      const sf = k0(() => deps.sealFile(data));
      try {
        const ref = toB64(deps.randomId());
        sealedFiles.set(ref, { key: toB64(sf.take_key()), s: data.length });
        while (sealedFiles.size > 8) sealedFiles.delete(sealedFiles.keys().next().value!); // abandoned uploads
        return { ref, ct: toB64(sf.take_ct()) };
      } finally {
        sf.free();
      }
    }
    if (req.cmd === 'p2pStart') {
      if (!(req.s > MAX_FILE && req.s <= MAX_P2P)) throw new EngineError('bad_input'); // ≤ 25 MiB goes through S3
      const sealer = k0(() => deps.fileSealer(req.s));
      const ref = toB64(deps.randomId());
      p2pSealers.set(ref, { sealer, s: req.s, hashes: [] });
      while (p2pSealers.size > 2) {
        const [old, x] = p2pSealers.entries().next().value!; // abandoned: at most two at a time
        x.sealer.free();
        p2pSealers.delete(old);
      }
      return { ref, n: sealer.chunks() };
    }
    if (req.cmd === 'p2pPush') {
      const x = p2pSealers.get(req.ref);
      if (!x) throw new EngineError('bad_input');
      const piece = k0(() => x.sealer.push(fromB64(req.data)));
      const h = deps.sha256(piece);
      x.hashes.push(h);
      return { piece: toB64(piece), h: toB64(h) };
    }
    if (req.cmd === 'linkLookup') {
      try {
        return { lookup: deps.linkLookup(req.code) };
      } catch (e) {
        throw new EngineError(kcoreCode(e));
      }
    }
    if (req.cmd === 'boot') await del([OLD_REC]); // The placeholder is dropped, never a failed restore
    if (failed) throw new EngineError('restore_failed');

    const { wrapKey, state } = await read();

    if (state === undefined) {
      if (req.cmd === 'boot') return { status: 'no_account' };
      if (req.cmd === 'linkStart') {
        // One link at a time, held in this worker only: a reload starts over.
        linking?.free();
        linking = null;
        const p = k0(() => deps.linkStart());
        linking = p;
        const b = (x: Bytes) => toB64(x);
        return { code: p.take_words(), lookup: p.nameplate, poll: b(p.poll), epk: b(p.epk), devicePk: b(p.device_pk), mlsPk: b(p.mls_pk), msgA: b(p.msg_a) };
      }
      if (req.cmd !== 'createAccount' && req.cmd !== 'restoreAccount' && req.cmd !== 'linkFinish') throw new EngineError('no_account');
      // Orphan key without state (nothing to lose): reuse it if sound, else replace it.
      const newKey = soundKey(wrapKey) ? null : await newWrapKey();
      const wk = newKey ?? (wrapKey as CryptoKey);
      const acc = fromB64(req.acc);
      const dev = fromB64(req.dev);
      let client: KClient;
      let extra: Omit<Results['createAccount'], 'acc' | 'dev' | 'pub'> | null = null;
      try {
        if (req.cmd === 'createAccount') {
          const na = Client.create_account(acc, dev);
          try {
            client = na.take_client();
            extra = {
              words: na.take_words(),
              backup: { id: toB64(na.backup_id), auth: toB64(na.backup_auth), data: toB64(na.backup) },
            };
          } finally {
            na.free();
          }
        } else if (req.cmd === 'linkFinish') {
          if (!linking) throw new EngineError('bad_input');
          const p = linking;
          linking = null;
          try {
            client = p.finish(acc, dev, fromB64(req.identityPk), fromB64(req.msgB), fromB64(req.sealed));
          } finally {
            p.free();
          }
        } else {
          client = Client.restore_account(req.words, fromB64(req.backup), pack(req.arks), acc, dev);
        }
      } catch (e) {
        throw e instanceof EngineError ? e : new EngineError(kcoreCode(e));
      }
      try {
        const pub = pubOf(client);
        let first: Extra | undefined;
        if (req.cmd !== 'restoreAccount') {
          // A new account or a newly linked device starts empty: an index or history left on this browser either
          // can't be opened by the new keys (another account's: every chat command would fail) or is stale (chats,
          // deletes and archive state moved on while this device was unlinked). Only the same account's TOFU pins
          // carry over to a linked device (I27), with their verified marks (I51). Same tx as the state.
          first = Object.fromEntries((await allKeys()).filter((x) => x !== 'wrapKey').map((x) => [x, null]));
          const old = await getRaw(INDEX);
          if (req.cmd === 'linkFinish' && old instanceof Uint8Array) {
            try {
              const { pins, ver } = JSON.parse(fromUtf8.decode(client.open_cache(INDEX_ID, old))) as Index;
              const ix: Index = { v: 1, pins, seen: [], chats: {}, ...(ver ? { ver } : {}) };
              first[INDEX] = client.seal_cache(INDEX_ID, utf8.encode(JSON.stringify(ix)));
            } catch {
              // another account's: dropped with the rest
            }
          }
        } else {
          // The old devices are gone, so new bundles get a new epoch at once; its sealed key waits in the
          // index until it is on the server. An index left on this device by the same account is kept.
          const ark = k0(() => client.arc_rotate());
          let ix: Index = { v: 1, pins: {}, seen: [], chats: {} };
          const old = await getRaw(INDEX);
          if (old instanceof Uint8Array) {
            try {
              ix = JSON.parse(fromUtf8.decode(client.open_cache(INDEX_ID, old))) as Index;
            } catch {
              // another account's, or unreadable: replaced
            }
          }
          ix.arc = { arks: ark.length ? [toB64(ark)] : [], dirty: ix.arc?.dirty ?? [], devs: [req.dev], ...(ix.arc?.restored ? { restored: true } : {}) };
          first = { [INDEX]: client.seal_cache(INDEX_ID, utf8.encode(JSON.stringify(ix))) };
        }
        if (first[INDEX]) first[OWNER] = acc;
        await persist(client, 0, wk, newKey, req.acc, req.dev, first); // persist before the reply
        return { acc: req.acc, dev: req.dev, pub, ...extra } as Results['createAccount'] | Results['restoreAccount'] | Results['linkFinish'];
      } finally {
        client.free();
      }
    }

    // Never generate a new key here: that would orphan the stored state.
    if (!isState(state) || !soundKey(wrapKey)) throw new EngineError('restore_failed');
    if (req.cmd === 'createAccount' || req.cmd === 'restoreAccount' || req.cmd === 'linkStart' || req.cmd === 'linkFinish')
      throw new EngineError('account_exists');
    const acc = fromB64(state.acc);
    const dev = fromB64(state.dev);
    let client: KClient;
    let K: Uint8Array | null = null;
    try {
      K = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bytes(state.iv), additionalData: wrapAad(acc, dev) }, wrapKey, bytes(state.wrappedKey)));
      client = Client.import_state(K, state.blob, acc, dev);
    } catch {
      throw new EngineError('restore_failed');
    } finally {
      K?.fill(0);
    }

    try {
      switch (req.cmd) {
        case 'boot':
          return { status: 'ready', acc: state.acc, dev: state.dev };
        case 'publicKeys':
          return { acc: state.acc, dev: state.dev, pub: pubOf(client) };
        case 'signSession':
          try {
            return { sig: toB64(client.sign_session(fromB64(req.nonce))) };
          } catch (e) {
            throw new EngineError(kcoreCode(e));
          }
        case 'checkpoint':
          return { counter: await persist(client, state.counter, wrapKey, null, state.acc, state.dev) };
        case 'canLink':
          return { can: client.can_link() };
        default:
          return await chat(req, client, state, wrapKey);
      }
    } finally {
      client.free();
    }
  }

  // ---- chats. Every change is saved with the state in one transaction before the reply (I29). ----
  // A chat is keyed by the other account (1:1) or by its room id (group); both are 16-byte ids.
  type ChatReq = Exclude<
    Req,
    {
      cmd:
        | 'boot'
        | 'publicKeys'
        | 'signSession'
        | 'checkpoint'
        | 'reset'
        | 'recoveryProof'
        | 'createAccount'
        | 'restoreAccount'
        | 'linkStart'
        | 'linkLookup'
        | 'linkFinish'
        | 'canLink'
        | 'hashEmails'
        | 'fileSeal'
        | 'p2pStart'
        | 'p2pPush';
    }
  >;

  async function chat(req: ChatReq, client: KClient, state: StateRec, wk: CryptoKey): Promise<Results[ChatReq['cmd']]> {
    const k = <T>(f: () => T): T => {
      try {
        return f();
      } catch (e) {
        throw new EngineError(kcoreCode(e));
      }
    };
    const open = async <T>(id: Uint8Array, key: string, empty: T, heal: boolean): Promise<T> => {
      const blob = await getRaw(key);
      if (blob === undefined) return empty;
      try {
        return JSON.parse(fromUtf8.decode(client.open_cache(id, blob as Uint8Array))) as T;
      } catch {
        // An index another account wrote (or one from before the owner mark), or a history the index doesn't know,
        // was left by an account before a reset (every chat command failed): it
        // starts empty and the next save replaces it. This account's own records are never overwritten blindly: an
        // unreadable index fails, and an unreadable known chat's history marks that chat broken (I29).
        if (heal) return empty;
        throw new EngineError('internal');
      }
    };
    const seal = (id: Uint8Array, v: unknown) => client.seal_cache(id, utf8.encode(JSON.stringify(v)));
    const owner = await getRaw(OWNER);
    const foreign = !(owner instanceof Uint8Array) || toB64(owner) !== state.acc;
    const idx = await open<Index>(INDEX_ID, INDEX, { v: 1, pins: {}, seen: [], chats: {} }, foreign);
    const arc = (idx.arc ??= { arks: [], dirty: [] });
    /** A change to archive: it goes in that day's bundle of that chat (today's, unless a new message's server day). */
    const mark = (cid: string, m?: Msg, t = Date.now()) => {
      if (m) m.ed = Date.now();
      const key = `${cid}/${utcDay(t)}`;
      if (!arc.dirty.includes(key)) arc.dirty.push(key);
    };
    // ponytail: one record per chat, rewritten whole on each change; per-day records when chats grow (step 7).
    const hists = new Map<string, Hist>();
    const histOf = async (cid: string) => hists.get(cid) ?? hists.set(cid, await open<Hist>(fromB64(cid), hist(cid), { v: 1, msgs: [] }, !idx.chats[cid])).get(cid)!;
    const save = async (dropped: string[] = []) => {
      const extra: Extra = { [INDEX]: seal(INDEX_ID, idx), [OWNER]: fromB64(state.acc) };
      for (const [cid, h] of hists) extra[hist(cid)] = seal(fromB64(cid), h);
      for (const cid of dropped) extra[hist(cid)] = null;
      await persist(client, state.counter, wk, null, state.acc, state.dev, extra);
    };
    const own = pubOf(client).identityPk;
    // TOFU pin per account (I27): a different identity key for a known account blocks until the user accepts it.
    const pinOk = (m: ProfileT) => (m.acc === state.acc ? m.identityPk === own : (idx.pins[m.acc] ?? m.identityPk) === m.identityPk);
    const pair = (ms: ProfileT[]) => {
      const peer = ms.find((m) => m.acc !== state.acc);
      if (ms.length !== 2 || !peer || !ms.some((m) => m.acc === state.acc)) throw new EngineError('bad_input');
      return peer;
    };
    /** A group's members must be exactly the room's, me included, and at least one other account. */
    const roomOk = (ms: ProfileT[], room: Pick<RoomT, 'members'>) => {
      const accs = ms.map((m) => m.acc).sort();
      return accs.length >= 2 && accs.includes(state.acc) && JSON.stringify(accs) === JSON.stringify(Object.keys(room.members).sort());
    };
    const handles = (ms: ProfileT[]) => Object.fromEntries(ms.map((m) => [m.acc, m.handle]));
    const chatOf = (cid: string) => {
      const c = idx.chats[cid];
      if (!c) throw new EngineError('no_chat');
      return c;
    };
    const out = (cid: string, c: Chat, p: P2, mid = toB64(deps.randomId())): Out => ({
      peer: cid,
      grp: c.grp,
      mid,
      ct: toB64(k(() => client.encrypt(fromB64(c.grp), enc(p)))),
      room: !!c.room,
      quiet: p.t !== 'msg',
    });
    // A new group for a chat: the old one goes; pending messages are encrypted again for the new group, except in a
    // room that gained members since they were written (they'd read what was meant for a smaller group): those fail.
    // A chat never changes kind, and a room id is never an account's (a server can't swap a 1:1 for a group, I33).
    const adopt = async (cid: string, grp: string, set: Partial<Chat>, ms: ProfileT[]): Promise<Out[]> => {
      const old = idx.chats[cid];
      if ((old && !!old.room !== !!set.room) || (set.room && (cid === state.acc || cid in idx.pins || ms.some((m) => m.acc === cid))))
        throw new EngineError('bad_input');
      const added = set.room && old?.room ? Object.keys(set.room.members).some((a) => !(a in old.room!.members)) : false;
      if (old && old.grp !== grp) {
        try {
          client.drop_group(fromB64(old.grp));
        } catch {
          // already gone
        }
      }
      for (const m of ms) if (m.acc !== state.acc) idx.pins[m.acc] = m.identityPk;
      const c: Chat = { grp, handle: old?.handle ?? '', at: old?.at ?? Date.now(), last: old?.last ?? '', ...(old?.blocked ? { blocked: true } : {}), ...set };
      idx.chats[cid] = c;
      const h = await histOf(cid);
      const outs: Out[] = [];
      for (const m of h.msgs.filter((m) => m.st === 'pending')) {
        if (added) {
          m.st = 'failed';
          delete m.ct;
          continue;
        }
        const o = out(cid, c, msgPayload(m), m.mid);
        m.ct = o.ct;
        outs.push(o);
      }
      return outs;
    };
    /**
     * The bundle of one chat for one day: the messages the server took that day in full, and the changes to older
     * ones without their text: that day's, and every delete, so a restore can't bring back a deleted text.
     */
    const bundleOf = (c: Chat, h: Hist, day: string): BundleP => {
      const st = (m: Msg) => (m.st === 'pending' ? 'failed' : m.st);
      const dayOf = (m: Msg) => utcDay(m.sv ?? m.at);
      const msgs = h.msgs
        .filter((m) => dayOf(m) === day)
        .map((m) => {
          const v: Msg = { ...m, st: st(m) };
          delete v.ct;
          delete v.rd;
          delete v.ed;
          return v;
        });
      const ed = h.msgs
        .filter((m) => dayOf(m) < day && (m.del || (m.ed !== undefined && utcDay(m.ed) === day)))
        .map((m) => ({ mid: m.mid, st: st(m), ...(m.del ? { del: true } : {}), ...(m.reacts ? { reacts: m.reacts } : {}) }));
      const chat = { handle: c.handle, grp: c.grp, ...(c.room ? { room: { id: c.room.id, admins: c.room.admins, members: c.room.members } } : {}) };
      const b: BundleP = { v: 1, chat, msgs, ed };
      // ponytail: a day over 384 KiB keeps its newest messages; split bundles into parts if a chat ever gets there.
      while (b.msgs.length && utf8.encode(JSON.stringify(b)).length > MAX_BUNDLE_JSON) b.msgs.shift();
      return b;
    };
    const view = (cid: string, c: Chat): ChatT => ({ peer: cid, ...c });
    const target = async (cid: string, mid: string) => {
      const m = (await histOf(cid)).msgs.find((x) => x.mid === mid);
      if (!m || m.del) throw new EngineError('not_allowed');
      return m;
    };
    const touch = (c: Chat, text: string) => Object.assign(c, { at: Date.now(), last: text.slice(0, 80) });

    switch (req.cmd) {
      case 'keyPackages': {
        const kps: string[] = [];
        k(() => {
          for (let i = 0; i < req.n; i++) kps.push(toB64(client.key_package(false)));
        });
        let lastResort: string | undefined;
        if (req.lastResort) k(() => (lastResort = toB64(client.key_package(true))));
        await persist(client, state.counter, wk, null, state.acc, state.dev);
        return lastResort ? { kps, lastResort } : { kps };
      }
      case 'changedKeys':
        return { accs: req.members.filter((m) => !pinOk(m)).map((m) => m.acc) };
      case 'createChat': {
        const { room } = req;
        if (room && !roomOk(req.members, room)) throw new EngineError('bad_input');
        const cid = room ? room.id : pair(req.members).acc;
        if (!req.members.every(pinOk)) throw new EngineError('key_changed');
        const grp = fromB64(req.grp);
        const welcome = k(() => {
          client.create_group(grp);
          try {
            const r = client.add_members(grp, pack(req.kps.map((x) => x.kp)), records(req.members));
            const w = toB64(r.welcome);
            r.free();
            return w;
          } catch (e) {
            client.drop_group(grp); // no empty group left behind to block a retry
            throw e;
          }
        });
        const set: Partial<Chat> = room
          ? { room: { id: room.id, admins: room.admins, members: room.members }, ...(room.name ? { handle: cleanName(room.name) } : {}) }
          : { handle: pair(req.members).handle };
        const resend = await adopt(cid, req.grp, set, req.members);
        const c = idx.chats[cid]!;
        // The group's name travels inside MLS only: the rekeyer sends it first.
        if (c.room && c.handle) resend.unshift(out(cid, c, { t: 'meta', name: c.handle }));
        await save();
        return { welcome, resend };
      }
      case 'receive': {
        const acks: string[] = [];
        const resend: Out[] = [];
        const changed = new Set<string>();
        const delivered = new Map<string, string[]>(); // 1:1 peer → message ids to confirm (ticks)
        const calls: CallSig[] = [];
        const byGrp = (grp: string) => Object.entries(idx.chats).find(([, c]) => c.grp === grp);
        const broke = (cid: string, why: Chat['broken']) => {
          idx.chats[cid]!.broken = why;
          changed.add(cid);
        };
        const apply = async (cid: string, c: Chat, p: P, sender: string, rowId: string) => {
          const mine = sender === state.acc;
          const h = await histOf(cid);
          const find = (id: string) => h.msgs.find((x) => x.mid === id);
          if (p.v === 1 || p.t === 'msg') {
            if (p.v === 2 && p.f && !sizeOk(p.f)) delete p.f;
            if (p.v === 2 && p.p?.i && !sizeOk(p.p.i)) delete p.p.i;
            if (!p.text && !(p.v === 2 && (p.f || p.pf))) return; // a message is text, a file, or both
            const dup = find(p.v === 1 ? rowId : p.id);
            if (dup && (dup.mine ? state.acc : dup.from) === sender) return; // my other device's copy, or a resend after a restart
            // Another member's id: kept under a fresh one, so nobody can take over a message's replies, reactions or delete.
            const mid = dup ? toB64(deps.randomId()) : p.v === 1 ? rowId : p.id;
            const sv = Number(rowId.slice(0, 13)); // the mailbox id starts with the server's time in ms
            const m: Msg = { mid, mine, from: sender, text: p.text, ts: p.ts, at: Date.now(), st: mine ? 'sent' : 'in', ...(p.v === 2 && p.re ? { re: p.re } : {}) };
            if (p.v === 2 && p.f) m.f = cleanFile(p.f);
            if (p.v === 2 && p.p) m.p = cleanPrev(p.p);
            if (p.v === 2 && p.pf) m.pf = { ...p.pf, n: cleanFileName(p.pf.n), m: cleanText(p.pf.m, 80) };
            if (Number.isSafeInteger(sv) && sv > 0 && sv < m.at) m.sv = sv;
            h.msgs.push(m);
            mark(cid, m, m.sv ?? m.at);
            touch(c, lineOf(m));
            if (!c.room && !mine && p.v === 2) delivered.set(cid, [...(delivered.get(cid) ?? []), mid]);
          } else if (p.t === 'meta') {
            // Only an admin renames; a member who has no name yet takes the rekeyer's.
            const name = cleanName(p.name);
            if (!c.room || !name || !(c.room.admins.includes(sender) || !c.handle)) return;
            c.handle = name;
            mark(cid);
          } else if (p.t === 'react') {
            const m = find(p.id);
            if (!m || m.del) return;
            const r = { ...m.reacts };
            if (p.e) r[sender] = p.e;
            else delete r[sender];
            m.reacts = r;
            mark(cid, m);
          } else if (p.t === 'del') {
            const m = find(p.id);
            if (!m || (m.mine ? state.acc : m.from) !== sender) return; // only the author deletes for everyone
            Object.assign(m, { text: '', del: true });
            delete m.reacts;
            delete m.re;
            delete m.f;
            delete m.p;
            delete m.pf;
            mark(cid, m);
          } else if (p.t === 'rcpt') {
            if (c.room) return; // ticks are 1:1 only
            for (const id of p.ids) {
              const m = find(id);
              if (!m) continue;
              if (sender === cid && m.mine && RANK[m.st] < RANK[p.s === 'r' ? 'read' : 'delivered'] && m.st !== 'pending') {
                m.st = p.s === 'r' ? 'read' : 'delivered';
                mark(cid, m);
              }
              if (mine && p.s === 'r' && !m.mine) m.rd = true; // read on my other device
            }
          }
          changed.add(cid);
        };
        const one = async (it: (typeof req.items)[number]): Promise<void> => {
          if (it.kind === 'welcome') {
            const d = req.dirs[it.grp];
            if (!d) return; // the group is already gone on the server
            const ms = d.members;
            let cid: string;
            let set: Partial<Chat>;
            if (d.room) {
              const members = handles(ms);
              const room = { id: d.room.id, admins: d.room.admins, members };
              if (!roomOk(ms, room)) return;
              cid = room.id;
              set = { room };
            } else {
              let peer: ProfileT;
              try {
                peer = pair(ms);
              } catch {
                return;
              }
              cid = peer.acc;
              set = { handle: peer.handle };
            }
            if (!ms.every(pinOk)) {
              if (idx.chats[cid]) broke(cid, 'key_changed');
              return;
            }
            try {
              client.process_welcome(fromB64(it.ct), fromB64(it.grp), records(ms));
            } catch {
              if (idx.chats[cid]) broke(cid, 'failed');
              return;
            }
            resend.push(...(await adopt(cid, it.grp, set, ms)));
            changed.add(cid);
            return;
          }
          const hit = byGrp(it.grp);
          if (!hit) return; // a group this device never joined (or left)
          const [cid, c] = hit;
          let m: ReturnType<KClient['process_message']>;
          try {
            m = client.process_message(fromB64(it.ct), fromB64(it.grp));
          } catch {
            broke(cid, 'failed'); // the restart button makes a new group
            return;
          }
          try {
            const sender = toB64(m.sender_acc);
            const p = parsePayload(m.plaintext);
            if (toB64(m.group_id) !== it.grp || (!c.room && sender !== cid && sender !== state.acc)) broke(cid, 'failed');
            else if (p?.v === 2 && p.t === 'call') {
              // Never history; nothing from a blocked account (in a group too), nor this device's own.
              const dev = toB64(m.sender_dev);
              const sv = Number(it.id.slice(0, 13));
              const mineTo = !p.to || p.to.includes(state.dev); // an offer or answer for another device is dropped
              if (mineTo && !idx.chats[sender]?.blocked && dev !== state.dev && !c.broken && !c.gone && Number.isSafeInteger(sv))
                calls.push({ peer: cid, acc: sender, dev, c: p.c, k: p.k, ts: p.ts, sv, ...(p.video !== undefined ? { video: p.video } : {}), ...(p.sdp ? { sdp: p.sdp } : {}) });
            } else if (p && !(c.blocked && !c.room && sender === cid)) await apply(cid, c, p, sender, it.id);
          } finally {
            m.free();
          }
        };
        for (const it of req.items) {
          acks.push(it.id); // processed or not, the row is acked once this batch is saved (I29: no head-of-line blocking)
          if (idx.seen.includes(it.id)) continue;
          idx.seen.push(it.id);
          try {
            await one(it);
          } catch {
            // Never let one row stall the inbox (I29): its chat is marked broken and the row is acked.
            const hit = byGrp(it.grp);
            if (hit) broke(hit[0], 'failed');
            else if (it.kind === 'welcome') {
              try {
                client.drop_group(fromB64(it.grp)); // joined but not adopted: no orphan group
              } catch {
                // never joined
              }
            }
          }
        }
        for (const [cid, ids] of delivered) {
          const c = idx.chats[cid];
          if (c && !c.broken) resend.push(out(cid, c, { t: 'rcpt', ids: ids.slice(-50), s: 'd' }));
        }
        idx.seen = idx.seen.slice(-SEEN);
        await save();
        return { acks, changed: [...changed], resend, calls };
      }
      case 'send': {
        const c = chatOf(req.peer);
        if (c.broken) throw new EngineError('broken');
        if (c.gone || c.blocked) throw new EngineError('not_allowed');
        const h = await histOf(req.peer);
        const re = req.re && h.msgs.some((x) => x.mid === req.re && !x.del) ? req.re : undefined;
        const m: Msg = { mid: toB64(deps.randomId()), mine: true, text: req.text, ts: Date.now(), at: Date.now(), st: 'pending', ...(re ? { re } : {}) };
        const fileOf = (a: FileArg): FileP => {
          const sf = sealedFiles.get(a.ref);
          if (!sf) throw new EngineError('bad_input'); // this worker didn't seal it (or restarted since)
          if (fidSize(a.id) !== sealedLen(sf.s)) throw new EngineError('bad_input'); // not this file's upload
          return { id: a.id, key: sf.key, n: cleanFileName(a.n), m: cleanText(a.m, 80), s: sf.s, ...(a.w ? { w: a.w } : {}), ...(a.h ? { h: a.h } : {}) };
        };
        if (req.file) m.f = fileOf(req.file);
        if (req.prev) m.p = cleanPrev({ u: req.prev.u, t: req.prev.t, d: req.prev.d, s: req.prev.s, ...(req.prev.img ? { i: fileOf(req.prev.img) } : {}) });
        if (!m.text && !m.f) throw new EngineError('bad_input');
        if (enc(msgPayload(m)).length > MAX_JSON) throw new EngineError('too_long');
        const o = out(req.peer, c, msgPayload(m), m.mid);
        m.ct = o.ct;
        h.msgs.push(m);
        mark(req.peer, m);
        touch(c, lineOf(m));
        await save();
        for (const a of [req.file, req.prev?.img]) if (a) sealedFiles.delete(a.ref);
        return o;
      }
      case 'p2pSend': {
        const x = p2pSealers.get(req.ref);
        const c = chatOf(req.peer);
        if (!x || x.hashes.length !== x.sealer.chunks()) throw new EngineError('bad_input'); // not all sealed
        if (c.broken) throw new EngineError('broken');
        if (c.gone || c.blocked) throw new EngineError('not_allowed');
        const hashes = joined(x.hashes);
        const pf: PfP = { id: req.ref, key: toB64(x.sealer.key()), n: cleanFileName(req.n), m: cleanText(req.m, 80), s: x.s, root: toB64(deps.sha256(hashes)) };
        x.sealer.free();
        p2pSealers.delete(req.ref);
        const h = await histOf(req.peer);
        const m: Msg = { mid: toB64(deps.randomId()), mine: true, text: '', ts: Date.now(), at: Date.now(), st: 'pending', pf };
        const o = out(req.peer, c, msgPayload(m), m.mid);
        m.ct = o.ct;
        h.msgs.push(m);
        mark(req.peer, m);
        touch(c, lineOf(m));
        await save();
        return { ...o, id: pf.id, hashes: toB64(hashes) };
      }
      case 'p2pVerify':
      case 'p2pOpen': {
        // A P2P file of a message in this chat: the hash list must match the root MLS carried, each piece its hash.
        const pf = (await histOf(req.peer)).msgs.find((x) => x.mid === req.mid && !x.del)?.pf;
        if (!pf) throw new EngineError('not_allowed');
        // Checked here, not by the caller's order of calls: any member holds the key, only the hashes bind the sender's pieces.
        const n = p2pChunks(pf.s);
        const hashes = fromB64(req.hashes);
        const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, j) => v === b[j]);
        if (hashes.length !== 32 * n || !eq(deps.sha256(hashes), fromB64(pf.root))) throw new EngineError('decrypt_failed');
        if (req.i !== null && (req.piece === null || req.i >= n || !eq(deps.sha256(fromB64(req.piece)), hashes.subarray(32 * req.i, 32 * req.i + 32))))
          throw new EngineError('decrypt_failed');
        if (req.cmd === 'p2pVerify') return { done: true };
        const pt = k(() => deps.openPiece(fromB64(pf.key), fromB64(req.header), req.i, n, fromB64(req.piece)));
        return { data: toB64(pt.subarray(0, Math.max(0, Math.min(pt.length, pf.s - req.i * CHUNK)))) };
      }
      case 'callSend': {
        const c = chatOf(req.peer);
        if (c.broken || c.gone || c.blocked) throw new EngineError('not_allowed');
        const sdpK = sdpKind(req.k);
        const cid = req.c ?? (req.k === 'ring' ? toB64(deps.randomId()) : null); // a new call starts with its ring
        if (!cid) throw new EngineError('bad_input');
        if (sdpK !== (req.sdp !== null) || (req.sdp?.length ?? 0) > MAX_SDP || sdpK !== (req.to?.length === 1) || (req.k === 'ring') !== (req.video !== null) || req.to?.includes(state.dev))
          throw new EngineError('bad_input');
        const p: P2 = { t: 'call', c: cid, k: req.k, ts: req.ts, ...(req.video !== null ? { video: req.video } : {}), ...(req.sdp ? { sdp: req.sdp } : {}), ...(req.to ? { to: req.to } : {}) };
        if (enc(p).length > MAX_JSON) throw new EngineError('too_long');
        const o = out(req.peer, c, p);
        await save(); // the MLS sender ratchet moved: never reuse a generation after a restart
        return { ...o, c: cid, ...(req.k === 'ring' ? { ring: true as const } : {}), ...(req.to ? { to: req.to } : {}) };
      }
      case 'fileOpen': {
        // A file of a message in this chat, opened with the key its MLS message carried; trimmed to its true size.
        const m = (await histOf(req.peer)).msgs.find((x) => x.mid === req.mid);
        const f = req.part === 'f' ? m?.f : m?.p?.i;
        if (!m || !f || m.del) throw new EngineError('not_allowed');
        if (fromB64(req.ct).length !== sealedLen(f.s)) throw new EngineError('decrypt_failed');
        const pt = k(() => deps.openFile(fromB64(f.key), fromB64(req.ct)));
        if (pt.length < f.s) throw new EngineError('decrypt_failed');
        return { data: toB64(pt.subarray(0, f.s)) };
      }
      case 'react': {
        const c = chatOf(req.peer);
        if (!emojiOk(req.e)) throw new EngineError('bad_input');
        if (c.broken || c.gone) throw new EngineError('not_allowed');
        const m = await target(req.peer, req.mid);
        const r = { ...m.reacts };
        if (req.e) r[state.acc] = req.e;
        else delete r[state.acc];
        m.reacts = r;
        mark(req.peer, m);
        const o = out(req.peer, c, { t: 'react', id: req.mid, e: req.e });
        await save();
        return o;
      }
      case 'unsend': {
        const c = chatOf(req.peer);
        if (c.broken || c.gone) throw new EngineError('not_allowed');
        const m = await target(req.peer, req.mid);
        if (!m.mine || m.st === 'pending' || m.st === 'failed') throw new EngineError('not_allowed');
        Object.assign(m, { text: '', del: true });
        delete m.reacts;
        delete m.re;
        delete m.f;
        delete m.p;
        delete m.pf;
        mark(req.peer, m);
        const o = out(req.peer, c, { t: 'del', id: req.mid });
        await save();
        return o;
      }
      case 'rename': {
        const c = chatOf(req.peer);
        if (!c.room?.admins.includes(state.acc) || c.broken || c.gone) throw new EngineError('not_allowed');
        c.handle = cleanName(req.name);
        if (!c.handle) throw new EngineError('bad_input');
        mark(req.peer);
        const o = out(req.peer, c, { t: 'meta', name: c.handle });
        await save();
        return o;
      }
      case 'read': {
        const c = chatOf(req.peer);
        if (c.room || c.blocked || c.broken || c.gone) return { out: null };
        const fresh = (await histOf(req.peer)).msgs.filter((m) => !m.mine && !m.rd && !m.del && m.mid.length === 22);
        if (!fresh.length) return { out: null };
        for (const m of fresh) m.rd = true;
        const o = out(req.peer, c, { t: 'rcpt', ids: fresh.slice(-50).map((m) => m.mid), s: 'r' });
        await save();
        return { out: o };
      }
      case 'setChat': {
        const c = chatOf(req.peer);
        if (req.blocked !== null) c.blocked = req.blocked;
        if (req.gone !== null) c.gone = req.gone;
        if (req.room && c.room) c.room = { id: req.room.id, admins: req.room.admins, members: req.room.members };
        await save();
        return { done: true };
      }
      case 'markSent': {
        const m = (await histOf(req.peer)).msgs.find((x) => x.mid === req.mid);
        if (m?.st === 'pending') {
          m.st = 'sent';
          delete m.ct;
          mark(req.peer, m);
          await save();
        }
        return { done: true };
      }
      case 'chats':
        return { chats: Object.entries(idx.chats).map(([p, c]) => view(p, c)).sort((a, b) => b.at - a.at) };
      case 'history': {
        const c = chatOf(req.peer);
        const h = await histOf(req.peer);
        return {
          chat: view(req.peer, c),
          msgs: h.msgs.map((m): MsgT => {
            const v: Msg = { ...m };
            for (const k of ['ct', 'rd', 'ed', 'sv', 'f', 'p', 'pf'] as const) delete v[k];
            return { ...v, ...(m.f ? { file: fileView(m.f) } : {}), ...(m.p ? { prev: prevView(m.p) } : {}), ...(m.pf ? { p2p: p2pView(m.pf) } : {}) } as MsgT;
          }),
          pending: h.msgs.filter((m) => m.st === 'pending' && m.ct).map((m) => ({ peer: req.peer, grp: c.grp, mid: m.mid, ct: m.ct!, room: !!c.room, quiet: false })),
        };
      }
      case 'dropChat': {
        const c = chatOf(req.peer);
        try {
          client.drop_group(fromB64(c.grp));
        } catch {
          // already gone
        }
        delete idx.chats[req.peer];
        await save([req.peer]);
        return { done: true };
      }
      case 'linkApprove': {
        // A new device gets the epoch ring, so the current epoch must be this device's alone: a device removed
        // before the next sync must not read what comes after.
        if (!arc.devs || arc.devs.some((d) => d !== state.dev)) {
          const s = k(() => client.arc_rotate());
          if (s.length) arc.arks.push(toB64(s));
        }
        // Only the device holding the identity key approves (`policy`); wrong words or a swapped offer are only found
        // on the new device, whose box then does not open (I37).
        const b = fromB64;
        const r = k(() => client.link_approve(req.code, b(req.dev), b(req.epk), b(req.devicePk), b(req.mlsPk), b(req.msgA)));
        try {
          // The new device now holds this epoch: removing it later must rotate (the alone check in arcSeal).
          arc.devs = [state.dev, req.dev];
          await save();
          return { identityPk: toB64(r.identity_pk), msgB: toB64(r.msg_b), sealed: toB64(r.sealed) };
        } finally {
          r.free();
        }
      }
      case 'arcSeal': {
        let dirty = false;
        if (req.devs) {
          // Rotate when this device is now alone but the current epoch was made with another one (a removal,
          // #5). With at most 2 devices, nobody current misses the new key.
          // An index that never saw the device list (a first run) rotates once too.
          const alone = req.devs.length === 1 && req.devs[0] === state.dev;
          if (alone && (!arc.devs || arc.devs.some((d) => d !== state.dev))) {
            const s = k(() => client.arc_rotate());
            if (s.length) arc.arks.push(toB64(s));
            dirty = true;
          }
          if (JSON.stringify(arc.devs) !== JSON.stringify(req.devs)) {
            arc.devs = [...req.devs];
            dirty = true;
          }
        }
        // The server takes only today and yesterday (UTC). An older mark moves to today: today's bundle carries every
        // delete of the chat, so a delete made offline still reaches the server (its text never moves, I4).
        const days = [utcDay(Date.now()), utcDay(Date.now() - 86_400_000)];
        const keep = [
          ...new Set(arc.dirty.filter((key) => idx.chats[key.slice(0, 22)]).map((key) => (days.includes(key.slice(23)) ? key : `${key.slice(0, 22)}/${days[0]}`))),
        ];
        if (keep.length !== arc.dirty.length || keep.some((key, i) => key !== arc.dirty[i])) {
          arc.dirty = keep;
          dirty = true;
        }
        const bundles = [];
        for (const key of keep) {
          const [cid, day] = key.split('/') as [string, string];
          const plain = utf8.encode(JSON.stringify(bundleOf(idx.chats[cid]!, await histOf(cid), day)));
          bundles.push({ ref: key, chat: cid, day, ct: toB64(k(() => client.seal_bundle(fromB64(cid), Number(day), plain))) });
        }
        if (dirty) await save();
        return { restored: !!arc.restored, arks: [...arc.arks], bundles };
      }
      case 'arcDone': {
        arc.dirty = arc.dirty.filter((key) => !req.refs.includes(key));
        arc.arks = arc.arks.filter((a) => !req.arks.includes(a));
        if (req.rotate) {
          // Another device took this epoch number with another key (epoch_taken): recovery couldn't open the
          // bundles sealed with ours, so they get a fresh epoch before anything else is uploaded.
          const s = k(() => client.arc_rotate());
          if (s.length) arc.arks.push(toB64(s));
        }
        await save();
        return { done: true };
      }
      case 'arcRestore': {
        // Merged by message id, oldest day first: a later change wins, a delete always wins.
        const changed = new Set<string>();
        const items = [...req.items].sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));
        for (const it of items) {
          let b: BundleP;
          try {
            b = Bundle.parse(JSON.parse(fromUtf8.decode(client.open_bundle(fromB64(it.chat), Number(it.day), fromB64(it.ct)))));
          } catch {
            continue; // an epoch this device doesn't hold, or damaged: skipped
          }
          const cid = it.chat;
          if (cid === state.acc) continue;
          let c = idx.chats[cid];
          if (!c) {
            // A chat this index lost. If kcore no longer has its group, it restarts (1:1) or rekeys (group) as usual.
            let has = true;
            try {
              client.members(fromB64(b.chat.grp));
            } catch {
              has = false;
            }
            // A 1:1 handle must look like one (a bundle is only as honest as every device that held the epoch).
            if (!b.chat.room && !/^[a-z0-9_]{3,20}$/.test(b.chat.handle)) continue;
            c = { grp: b.chat.grp, handle: b.chat.room ? cleanName(b.chat.handle) : b.chat.handle, at: 0, last: '', ...(b.chat.room ? { room: b.chat.room } : {}), ...(has ? {} : { broken: 'failed' as const }) };
            idx.chats[cid] = c;
          }
          const h = await histOf(cid);
          const merge = (have: Msg, m: Pick<Msg, 'st' | 'del' | 'reacts'>) => {
            if (m.del) {
              Object.assign(have, { text: '', del: true });
              delete have.reacts;
              delete have.re;
              delete have.f;
              delete have.p;
            } else if (!have.del && m.reacts) have.reacts = m.reacts;
            if (have.mine && have.st !== 'failed' && m.st !== 'failed' && RANK[m.st] > RANK[have.st]) {
              have.st = m.st;
              delete have.ct;
            }
          };
          for (const m of b.msgs) {
            const have = h.msgs.find((x) => x.mid === m.mid);
            if (have) merge(have, m);
            else h.msgs.push(m);
          }
          for (const e of b.ed) {
            const have = h.msgs.find((x) => x.mid === e.mid);
            if (have) merge(have, e);
          }
          h.msgs.sort((x, y) => x.at - y.at);
          const last = h.msgs.at(-1);
          if (last && last.at > c.at) Object.assign(c, { at: last.at, last: lineOf(last).slice(0, 80) });
          changed.add(cid);
        }
        if (req.last) arc.restored = true;
        await save();
        return { changed: [...changed] };
      }
      case 'acceptKey': {
        idx.pins[req.acc] = req.identityPk;
        // Restart with the new key: the 1:1 with that account, and every group it is in.
        for (const [cid, c] of Object.entries(idx.chats))
          if (c.broken === 'key_changed' && (cid === req.acc || c.room?.members[req.acc] !== undefined)) c.broken = 'failed';
        await save();
        return { done: true };
      }
      case 'safety': {
        const pk = idx.pins[req.acc];
        if (!pk || req.acc === state.acc) throw new EngineError('bad_input');
        const ver = idx.ver?.[req.acc];
        const number = deps.safetyNumber(fromB64(state.acc), fromB64(own), fromB64(req.acc), fromB64(pk));
        return { number, verified: ver === pk, was: ver !== undefined && ver !== pk };
      }
      case 'verify': {
        const pk = idx.pins[req.acc];
        if (!pk || req.acc === state.acc) throw new EngineError('bad_input');
        if (req.number === null) delete idx.ver?.[req.acc];
        else {
          // Bound to the digits the user compared: a key that changed since they were shown is not marked.
          if (deps.safetyNumber(fromB64(state.acc), fromB64(own), fromB64(req.acc), fromB64(pk)) !== req.number) throw new EngineError('key_changed');
          (idx.ver ??= {})[req.acc] = pk;
        }
        await save();
        return { done: true };
      }
    }
  }

  return {
    handle(req: Req): Promise<Res> {
      return locks.request('kcore-state', async () => {
        try {
          return { id: req.id, ok: true, result: await result(req) };
        } catch (e) {
          const code = e instanceof EngineError ? e.code : 'internal';
          if (code === 'restore_failed') failed = true;
          if (req.cmd === 'boot' && code === 'restore_failed') return { id: req.id, ok: true, result: { status: 'restore_failed' } };
          return { id: req.id, ok: false, code };
        }
      });
    },
  };
}
