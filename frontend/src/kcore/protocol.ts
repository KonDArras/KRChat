// Worker message protocol. Hand-written union; bytes cross only as base64url strings. reply() refuses
// anything that looks like key material. Chat arguments that come from the server are checked with the shared schemas.
import { z } from 'zod';
import { DirGroupRes, Kp, MAX_GROUP, MsgId, Profile, WelcomeCt } from '../../../shared/chat.ts';
import { Ark, Id, B32, MAX_ARKS } from '../../../shared/auth.ts';
import { ARC_GET_MAX, BundleCt, Day, MATCH_MAX } from '../../../shared/arc.ts';
import { CHUNK, Fid, HEADER, MAX_FILE, MAX_P2P, MAX_SEALED, MAX_URL, p2pChunks } from '../../../shared/files.ts';
export type Pub = { identityPk: string; devicePk: string; mlsPk: string; deviceCert: string };
export type BootStatus = 'no_account' | 'ready' | 'restore_failed';

type R<C extends string, F = object> = { id: number; cmd: C } & F;
export type Req =
  | R<'boot'>
  | R<'checkpoint'>
  | R<'publicKeys'>
  | R<'reset'>
  | R<'createAccount', { acc: string; dev: string }>
  | R<'signSession', { nonce: string }>
  | R<'recoveryProof', { words: string }>
  | R<'restoreAccount', { words: string; backup: string; arks: string[]; acc: string; dev: string }>
  | R<'linkStart'>
  | R<'linkLookup', { code: string }>
  | R<'linkFinish', { acc: string; dev: string; identityPk: string; msgB: string; sealed: string }>
  | R<'linkApprove', { code: string; dev: string; epk: string; devicePk: string; mlsPk: string; msgA: string }>
  | R<'canLink'>
  | R<'keyPackages', { n: number; lastResort: boolean }>
  | R<'createChat', { grp: string; members: ProfileT[]; kps: { acc: string; dev: string; kp: string }[]; room: RoomT | null }>
  | R<'receive', { items: Item[]; dirs: Record<string, DirT> }>
  | R<'send', { peer: string; text: string; re: string | null; file: FileArg | null; prev: PrevArg | null }>
  | R<'callSend', { peer: string; c: string | null; k: CallKind; video: boolean | null; sdp: string | null; to: string[] | null; ts: number }>
  | R<'fileSeal', { data: string }>
  | R<'p2pStart', { s: number }>
  | R<'p2pPush', { ref: string; data: string }>
  | R<'p2pSend', { ref: string; peer: string; n: string; m: string }>
  | R<'p2pVerify', { peer: string; mid: string; hashes: string; i: number | null; piece: string | null }>
  | R<'p2pOpen', { peer: string; mid: string; hashes: string; i: number; header: string; piece: string }>
  | R<'fileOpen', { peer: string; mid: string; part: 'f' | 'i'; ct: string }>
  | R<'react', { peer: string; mid: string; e: string }>
  | R<'unsend', { peer: string; mid: string }>
  | R<'rename', { peer: string; name: string }>
  | R<'read', { peer: string }>
  | R<'changedKeys', { members: ProfileT[] }>
  | R<'setChat', { peer: string; blocked: boolean | null; gone: boolean | null; room: RoomT | null }>
  | R<'markSent', { peer: string; mid: string }>
  | R<'chats'>
  | R<'history', { peer: string }>
  | R<'dropChat', { peer: string }>
  | R<'acceptKey', { acc: string; identityPk: string }>
  | R<'safety', { acc: string }>
  | R<'verify', { acc: string; number: string | null }>
  | R<'arcSeal', { devs: string[] | null }>
  | R<'arcDone', { refs: string[]; arks: string[]; rotate: boolean }>
  | R<'arcRestore', { items: BundleT[]; last: boolean }>
  | R<'hashEmails', { emails: string[] }>;
export type Cmd = Req['cmd'];

export type ProfileT = z.infer<typeof Profile>;
/** A file to send: `ref` names a file this worker sealed (its key stays in the worker), `id` the server's fid. */
export type FileArg = { ref: string; id: string; n: string; m: string; w: number | null; h: number | null };
/** A link preview to send: the unfurl text and, optionally, its re-encoded image as a sealed file. */
export type PrevArg = { u: string; t: string; d: string; s: string; img: FileArg | null };
/** A file as the UI sees it: never its key. `s` is the true size in bytes. */
export type FileT = { id: string; n: string; m: string; s: number; w?: number; h?: number };
/** A P2P file as the UI sees it: never its key. `id` names its pieces on the devices that hold it. */
export type P2pT = { id: string; n: string; m: string; s: number };
export type PrevT = { u: string; t: string; d?: string; s?: string; img?: FileT };
/** A history bundle as the server stores it: chat, UTC day, the device that wrote it, kcore ciphertext. */
export type BundleT = { chat: string; day: string; dev: string; ct: string };
export type DirT = z.infer<typeof DirGroupRes>;
export type Item = { id: string; grp: string; kind: 'app' | 'welcome'; ct: string };
/** A group: the server's room id and admins, the members' handles and, for its creator, the name. */
export type RoomT = { id: string; admins: string[]; members: Record<string, string>; name?: string };
/**
 * A message to (re)send: after a restart its pending messages are encrypted again for the new group. `peer` is the
 * chat's key: the other account of a 1:1, or the room id of a group (`room`). `quiet`: no push for it (I35).
 */
export type Out = { peer: string; grp: string; mid: string; ct: string; room: boolean; quiet: boolean; ring?: true; to?: string[] };
/** Calls, and (p…) P2P file transfers: `pget` to the chat, `poffer`/`panswer` to one device. */
export type CallKind = 'ring' | 'join' | 'offer' | 'answer' | 'leave' | 'pget' | 'poffer' | 'panswer';
/** SDP inside MLS: one offer or answer, not trickled. */
export const MAX_SDP = 10_000;
/**
 * A call message, never history: who sent it (kcore's authenticated account and device), in which chat
 * (`peer`), the call id `c`, the sender's time `ts` and the server's `sv` (ms), so the UI drops stale ones.
 */
export type CallSig = { peer: string; acc: string; dev: string; c: string; k: CallKind; ts: number; sv: number; video?: boolean; sdp?: string };
export type ChatT = {
  peer: string;
  /** The other person's handle (1:1) or the group's name (empty until its first `meta` message arrives). */
  handle: string;
  grp: string;
  at: number;
  last: string;
  broken?: 'failed' | 'key_changed';
  room?: RoomT;
  blocked?: boolean;
  /** Removed from the group, or it no longer exists. */
  gone?: boolean;
};
/** `st` of my messages: pending → sent → delivered → read (1:1 ticks only). `re` is the replied-to mid. */
export type MsgT = {
  mid: string;
  mine: boolean;
  from?: string;
  text: string;
  ts: number;
  at: number;
  /** failed: written before members were added to the group, so it was never sent. */
  st: 'pending' | 'sent' | 'delivered' | 'read' | 'in' | 'failed';
  re?: string;
  reacts?: Record<string, string>;
  del?: boolean;
  file?: FileT;
  prev?: PrevT;
  p2p?: P2pT;
};

export type Results = {
  boot: { status: BootStatus; acc?: string; dev?: string };
  checkpoint: { counter: number };
  publicKeys: { acc: string; dev: string; pub: Pub };
  reset: { done: true };
  createAccount: { acc: string; dev: string; pub: Pub; words: string; backup: { id: string; auth: string; data: string } };
  signSession: { sig: string };
  recoveryProof: { backupId: string; backupAuth: string };
  restoreAccount: { acc: string; dev: string; pub: Pub };
  /** Second device: the code to show and the offer to file; the keys stay in the worker. */
  /** `code` = the 4 words; `lookup` = word 1's index, the nameplate. */
  linkStart: { code: string; lookup: number; poll: string; epk: string; devicePk: string; mlsPk: string; msgA: string };
  linkLookup: { lookup: number };
  linkFinish: { acc: string; dev: string; pub: Pub };
  linkApprove: { identityPk: string; msgB: string; sealed: string };
  canLink: { can: boolean };
  keyPackages: { kps: string[]; lastResort?: string };
  createChat: { welcome: string; resend: Out[] };
  receive: { acks: string[]; changed: string[]; resend: Out[]; calls: CallSig[] };
  /** `c`: the call id (a ring with `c: null` starts a new call). */
  callSend: Out & { c: string };
  send: Out;
  /** `ref` for the send that names this file; `ct` goes to S3. */
  fileSeal: { ref: string; ct: string };
  /** The file's bytes (base64url), trimmed to its true size. */
  fileOpen: { data: string };
  /** A P2P file being sealed: `ref` becomes its id; `n` pieces. */
  p2pStart: { ref: string; n: number };
  /** The next sealed piece and its SHA-256. */
  p2pPush: { piece: string; h: string };
  /** The manifest message; `hashes` (the pieces' SHA-256s, joined) is what holders serve with the pieces. */
  p2pSend: Out & { id: string; hashes: string };
  p2pVerify: { done: true };
  /** Piece i's bytes, trimmed to the file's true size. */
  p2pOpen: { data: string };
  react: Out;
  unsend: Out;
  rename: Out;
  read: { out: Out | null };
  setChat: { done: true };
  changedKeys: { accs: string[] };
  markSent: { done: true };
  chats: { chats: ChatT[] };
  history: { chat: ChatT; msgs: MsgT[]; pending: Out[] };
  dropChat: { done: true };
  acceptKey: { done: true };
  /** The 60-digit safety number with the pinned key; `verified` while that key is the one marked, `was` when an older key was. */
  safety: { number: string; verified: boolean; was: boolean };
  verify: { done: true };
  /**
   * What to upload: the sealed epoch keys not yet on the server and today's and yesterday's changed bundles
   * (`ref` = chat/day, for arcDone; never `key`: reply() refuses that name). `restored`: this index has already pulled the history from the server.
   */
  arcSeal: { restored: boolean; arks: string[]; bundles: { ref: string; chat: string; day: string; ct: string }[] };
  arcDone: { done: true };
  arcRestore: { changed: string[] };
  hashEmails: { hashes: string[] };
};

export type ErrCode =
  | 'restore_failed'
  | 'persist_failed'
  | 'stale_state'
  | 'bad_input'
  | 'internal'
  | 'no_account'
  | 'account_exists'
  | 'bad_code'
  | 'decrypt_failed'
  | 'policy'
  | 'key_changed'
  | 'broken'
  | 'too_long'
  | 'no_chat'
  | 'not_allowed';
export type Res = { id: number; ok: true; result: Results[Cmd] } | { id: number; ok: false; code: ErrCode };

const B22 = /^[A-Za-z0-9_-]{22}$/;
const B43 = /^[A-Za-z0-9_-]{43}$/;
const B64 = /^[A-Za-z0-9_-]{1,512}$/;
const str = (re: RegExp) => (v: unknown) => typeof v === 'string' && re.test(v);
const words = (v: unknown) => typeof v === 'string' && v.length > 0 && v.length <= 300;
const code = (v: unknown) => typeof v === 'string' && v.length > 0 && v.length <= 128; // kcore's own cap
const B44 = /^[A-Za-z0-9_-]{44}$/; // a SPAKE2 message
const BOX = /^[A-Za-z0-9_-]{1,2000}$/; // the link box (shared/auth.ts Sealed)
const zod = (s: z.ZodType) => (v: unknown) => s.safeParse(v).success;
const Item = z.object({ id: MsgId, grp: Id, kind: z.enum(['app', 'welcome']), ct: WelcomeCt }).strict();
const Members = z.array(Profile).min(1).max(MAX_GROUP);
/** The UI's limit is 4,000 characters; the worker re-checks it with the 12,288-byte JSON cap (I6). */
export const MAX_TEXT = 4000;
export const MAX_NAME = 60;
/** A reaction is one emoji (a grapheme can be several code points: flags, skin tones, ZWJ sequences). */
export const MAX_EMOJI = 16;
const Room = z
  .object({
    id: Id,
    admins: z.array(Id).max(MAX_GROUP),
    members: z.record(Id, z.string().max(20)).refine((o) => Object.keys(o).length <= MAX_GROUP),
    name: z.string().max(MAX_NAME).optional(),
  })
  .strict();
const nullable = (s: z.ZodType) => zod(s.nullable());
/** Base64url of up to `max` bytes (files cross the worker boundary as strings, like every other byte array). */
const b64Bytes = (max: number) => (v: unknown) => typeof v === 'string' && v.length <= Math.ceil((max * 4) / 3) && /^[A-Za-z0-9_-]*$/.test(v);
const FileArgS = z
  .object({ ref: Id, id: Fid, n: z.string().min(1).max(255), m: z.string().max(255), w: z.number().int().min(1).max(16_384).nullable(), h: z.number().int().min(1).max(16_384).nullable() })
  .strict();
const PrevArgS = z.object({ u: z.string().max(MAX_URL), t: z.string().max(200), d: z.string().max(300), s: z.string().max(60), img: FileArgS.nullable() }).strict();

// Exact field set per command: a missing, extra or malformed field rejects the request.
const SHAPES: Record<Cmd, Record<string, (v: unknown) => boolean>> = {
  boot: {},
  checkpoint: {},
  publicKeys: {},
  reset: {},
  createAccount: { acc: str(B22), dev: str(B22) },
  signSession: { nonce: str(B43) },
  recoveryProof: { words },
  restoreAccount: { words, backup: str(B64), arks: zod(z.array(Ark).max(MAX_ARKS)), acc: str(B22), dev: str(B22) },
  linkStart: {},
  linkLookup: { code },
  linkFinish: { acc: str(B22), dev: str(B22), identityPk: str(B43), msgB: str(B44), sealed: str(BOX) },
  linkApprove: { code, dev: str(B22), epk: str(B43), devicePk: str(B43), mlsPk: str(B43), msgA: str(B44) },
  canLink: {},
  keyPackages: { n: zod(z.number().int().min(0).max(20)), lastResort: zod(z.boolean()) },
  createChat: {
    grp: str(B22),
    members: zod(Members),
    kps: zod(z.array(z.object({ acc: Id, dev: Id, kp: Kp }).strict()).min(1).max(2 * MAX_GROUP)),
    room: nullable(Room),
  },
  receive: { items: zod(z.array(Item).max(50)), dirs: zod(z.record(Id, DirGroupRes).refine((o) => Object.keys(o).length <= 50)) },
  send: { peer: str(B22), text: zod(z.string().max(MAX_TEXT)), re: nullable(Id), file: nullable(FileArgS), prev: nullable(PrevArgS) },
  callSend: {
    peer: str(B22),
    c: nullable(Id),
    k: zod(z.enum(['ring', 'join', 'offer', 'answer', 'leave', 'pget', 'poffer', 'panswer'])),
    video: nullable(z.boolean()),
    sdp: nullable(z.string().min(1).max(MAX_SDP)),
    to: nullable(z.array(Id).min(1).max(3)),
    ts: zod(z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER)),
  },
  fileSeal: { data: b64Bytes(MAX_FILE) },
  fileOpen: { peer: str(B22), mid: str(B22), part: zod(z.enum(['f', 'i'])), ct: b64Bytes(MAX_SEALED) },
  p2pStart: { s: zod(z.number().int().min(MAX_FILE + 1).max(MAX_P2P)) },
  p2pPush: { ref: str(B22), data: b64Bytes(CHUNK) },
  p2pSend: { ref: str(B22), peer: str(B22), n: zod(z.string().min(1).max(255)), m: zod(z.string().max(255)) },
  p2pVerify: {
    peer: str(B22),
    mid: str(B22),
    hashes: b64Bytes(32 * p2pChunks(MAX_P2P)),
    i: nullable(z.number().int().min(0).max(p2pChunks(MAX_P2P) - 1)),
    piece: (v: unknown) => v === null || b64Bytes(HEADER + CHUNK + 16)(v),
  },
  p2pOpen: { peer: str(B22), mid: str(B22), hashes: b64Bytes(32 * p2pChunks(MAX_P2P)), i: zod(z.number().int().min(0).max(p2pChunks(MAX_P2P) - 1)), header: str(/^[A-Za-z0-9_-]{27}$/), piece: b64Bytes(HEADER + CHUNK + 16) },
  react: { peer: str(B22), mid: str(B22), e: zod(z.string().max(MAX_EMOJI)) },
  unsend: { peer: str(B22), mid: str(B22) },
  rename: { peer: str(B22), name: zod(z.string().min(1).max(MAX_NAME)) },
  read: { peer: str(B22) },
  changedKeys: { members: zod(Members) },
  setChat: { peer: str(B22), blocked: nullable(z.boolean()), gone: nullable(z.boolean()), room: nullable(Room) },
  markSent: { peer: str(B22), mid: str(B22) },
  chats: {},
  history: { peer: str(B22) },
  dropChat: { peer: str(B22) },
  acceptKey: { acc: str(B22), identityPk: zod(B32) },
  safety: { acc: str(B22) },
  verify: { acc: str(B22), number: nullable(z.string().regex(/^[0-9]{60}$/)) },
  arcSeal: { devs: nullable(z.array(Id).min(1).max(2)) },
  arcDone: { refs: zod(z.array(z.string().max(31)).max(1000)), arks: zod(z.array(Ark).max(MAX_ARKS)), rotate: zod(z.boolean()) },
  arcRestore: { items: zod(z.array(z.object({ chat: Id, day: Day, dev: Id, ct: BundleCt }).strict()).max(ARC_GET_MAX)), last: zod(z.boolean()) },
  hashEmails: { emails: zod(z.array(z.string().min(3).max(254)).min(1).max(MATCH_MAX)) },
};

export function parseReq(x: unknown): Req | null {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  if (typeof o.id !== 'number' || !Number.isSafeInteger(o.id)) return null;
  if (typeof o.cmd !== 'string' || !Object.hasOwn(SHAPES, o.cmd)) return null;
  const shape = SHAPES[o.cmd as Cmd];
  const keys = Object.keys(o);
  if (keys.length !== 2 + Object.keys(shape).length) return null;
  for (const [k, ok] of Object.entries(shape)) if (!Object.hasOwn(o, k) || !ok(o[k])) return null;
  return o as Req;
}

// Field names that would carry secrets. Contract fields (words, backup.data, sig, pub...) are b64 strings by design.
const FORBIDDEN_KEY = /^(key|blob|wrapped.*|state|.*sk|.*secret.*|archive.*)$/i;

function scan(v: unknown, depth: number): void {
  if (depth > 6) throw new Error('reply_too_deep');
  if (typeof v !== 'object' || v === null) return;
  if (typeof CryptoKey !== 'undefined' && v instanceof CryptoKey) throw new Error('reply_has_cryptokey');
  if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) throw new Error('reply_has_bytes');
  for (const [k, c] of Object.entries(v)) {
    if (FORBIDDEN_KEY.test(k)) throw new Error('reply_has_key_field');
    scan(c, depth + 1);
  }
}

export function reply(post: (r: Res) => void, r: Res): void {
  scan(r, 0);
  post(r);
}
