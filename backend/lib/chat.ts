// Step 5 slice A routes of the account Lambda: KeyPackages, directory, 1:1 chats and the mailbox.
// The server stores MLS ciphertext and opaque ids only (I1). Membership and device sets come from the database (I5).
//
// Rows (ARCHITECTURE §3):  DEV#<dev> KP#<id> / KPL (last resort)   one-time KeyPackages, 27 d
//                          DEV#<dev> MSG#<id>                      mailbox, 30 d
//                          DEV#<dev> SENT#<mid>                    send dedup, 1 d
//                          GRP#<grp> META                          {accs, devs, dm | room}, sliding 30 d
//                          ACC#<acc> MEM#<grp>                     1:1 membership, sliding 30 d
//                          DM#<a>#<b> -                            the live 1:1 of a sorted pair, sliding 30 d
//                          ROOM#<r> -                              a group: {grp, accs, admins, ver}, sliding 30 d
//                          ACC#<acc> ROOM#<r>                      the account's groups (for deletion), sliding 30 d
//                          ACC#<acc> BLK#<other>                   acc blocks other, until unblocked
//                          ACC#<other> BY#<acc>                    the reverse of BLK#, same tx, until unblocked
//                          DIR A#<acc>                             {acc, handle, name?, off?}, every account, no TTL
//                          ACC#<acc> FR#<other>                    {st: sent | in | ok}, a message request or friendship
//                          GRP#<grp> M#<id>                        a group message stored once, 30 d; the mailbox
//                                                                  rows of a group are references {grp, kind, ref}
import { randomBytes } from "node:crypto";
import type { z } from "zod";
import type * as C from "../../shared/chat.ts";
import { INBOX_PAGE, MAX_GROUP, MAX_ONE_TIME_KPS, MAX_WELCOME } from "../../shared/chat.ts";
import { DirEntry, MAX_DIR } from "../../shared/dir.ts";
import { deps } from "./deps.ts";
import { err, ok, window, type Ctx } from "./handler.ts";
import { newId } from "./kc.ts";
import { closeDevice, notifyDevices } from "./notify.ts";
import { nowSec, type Item, type Store, type TxOp } from "./store.ts";

type In<T extends z.ZodType> = z.infer<T>;
type Dev = { acc: string; dev: string };
const DAY = 86_400;
const TTL = 30 * DAY;
/** One day under the 28-day KeyPackage lifetime, so a claimed package is never expired at the peer. */
const KP_TTL = 27 * DAY;
const acc = (a: string, sk: string) => ({ pk: `ACC#${a}`, sk });
const meta = (grp: string) => ({ pk: `GRP#${grp}`, sk: "META" });
export const roomKey = (r: string) => ({ pk: `ROOM#${r}`, sk: "-" });
const MAX_BLOCKS = 200;
/** Seconds after which a group whose Welcome never arrived may be replaced. */
const STUCK = 120;

/**
 * An account's devices changed (added, removed, recovered, disabled): every group it is in gets a new stamp, so the
 * next send there answers members_changed and the group is rekeyed with the live devices.
 */
export async function devicesChanged(db: Store, a: string) {
  for (const row of await db.query(`ACC#${a}`, "ROOM#")) await db.set(roomKey(row.sk.slice(5)), { stamp: newId() });
}
export const dmKey = (a: string, b: string) => ({ pk: a < b ? `DM#${a}#${b}` : `DM#${b}#${a}`, sk: "-" });
const limited = async (db: Store, ...c: ReturnType<typeof window>[]) => !(await db.incr(c));
const msgId = () => String(Date.now()).padStart(13, "0") + randomBytes(6).toString("base64url");

/** The account's profile for kcore (I27), or undefined if it isn't active or has no device. */
async function profile(db: Store, a: string) {
  const p = await db.get(acc(a, "PROFILE"));
  if (!p || p.status !== "active") return undefined;
  const devs = await db.query(`ACC#${a}`, "DEV#");
  if (!devs.length) return undefined;
  return {
    acc: a,
    handle: String(p.handle),
    identityPk: String(p.identityPk),
    devices: devs.map((d) => ({ dev: String(d.dev), devicePk: String(d.devicePk), mlsPk: String(d.mlsPk), deviceCert: String(d.deviceCert) })),
  };
}

const devsOf = (ps: { acc: string; devices: { dev: string }[] }[]): Dev[] =>
  ps.flatMap((p) => p.devices.map((d) => ({ acc: p.acc, dev: d.dev }))).sort((x, y) => (x.dev < y.dev ? -1 : 1));
const sameDevs = (a: Dev[], b: Dev[]) => JSON.stringify(a) === JSON.stringify(b);
const profiles = async (db: Store, accs: string[]) => (await Promise.all(accs.map((a) => profile(db, a)))).filter((p) => p !== undefined);
const strs = (v: unknown) => v as string[];
/** Whether `by` blocks `who`. */
const blocks = async (db: Store, by: string, who: string) => !!(await db.get(acc(by, `BLK#${who}`)));
const anyBlocks = async (db: Store, bys: string[], who: string) => (await Promise.all(bys.map((b) => blocks(db, b, who)))).some(Boolean);

/**
 * The chat a group id belongs to, if account `a` is in it (I5): a 1:1 by its MEM row, a group by its room's member
 * list, so a removed member loses access at once, before any rekey.
 */
async function chatOf(db: Store, grp: string, a: string) {
  const m = await db.get(meta(grp));
  if (!m) return undefined;
  if (!m.room) return (await db.get(acc(a, `MEM#${grp}`))) ? { m, accs: strs(m.accs) } : undefined;
  const r = await db.get(roomKey(String(m.room)));
  return r && strs(r.accs).includes(a) ? { m, accs: strs(r.accs), r } : undefined;
}

export async function keyStatus(db: Store, dev: string) {
  const [kps, lr] = await Promise.all([db.query(`DEV#${dev}`, "KP#"), db.get({ pk: `DEV#${dev}`, sk: "KPL" })]);
  return { count: kps.length, lastResort: !!lr };
}

// 10 uploads per device per day, at most 20 one-time packages stored (count-then-put; the race is accepted, as for invites).
async function keysUpload(i: In<typeof C.KeysUploadReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`kp#${c.dev}`, DAY, 10))) return err(429, "rate_limited");
  const have = await db.query(`DEV#${c.dev}`, "KP#");
  if (have.length + i.kps.length > MAX_ONE_TIME_KPS) return err(409, "too_many");
  const expiresAt = nowSec() + KP_TTL;
  const ops: TxOp[] = i.kps.map((kp) => ({ put: { pk: `DEV#${c.dev}`, sk: `KP#${newId()}`, kp, expiresAt } }));
  if (i.lastResort) ops.push({ put: { pk: `DEV#${c.dev}`, sk: "KPL", kp: i.lastResort, expiresAt } });
  if (ops.length && !(await db.tx(ops))) return err(409, "conflict");
  return ok(await keyStatus(db, c.dev));
}

// Exact handle only, 30 lookups per account per hour. Unknown, disabled, deleted, reserved, self and a blocker all give the same 404.
async function dirHandle(i: In<typeof C.DirHandleReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`dir#${c.acc}`, 3600, 30))) return err(429, "rate_limited");
  const h = await db.get({ pk: `H#${i.handle}`, sk: "-" });
  const p = h?.acc && h.acc !== c.acc && !(await blocks(db, String(h.acc), c.acc)) ? await profile(db, String(h.acc)) : undefined;
  return p ? ok(p) : err(404, "not_found");
}

// ---- people and message requests ----
const friendKey = (a: string, b: string) => acc(a, `FR#${b}`);
const friends = (a: string, b: string): TxOp[] => [{ put: { ...friendKey(a, b), st: "ok" } }, { put: { ...friendKey(b, a), st: "ok" } }];
/** The directory row. Signup writes it without a name, `account/name` adds the name. */
export const dirRow = (handle: string, a: string) => ({ pk: "DIR", sk: `A#${a}`, acc: a, handle });
/** Adds the row of an account made before message requests, so the admin's table is complete. Never replaces one. */
export async function ensureListed(db: Store, p: Item, a: string) {
  const row = dirRow(String(p.handle), a);
  if (await db.get(row)) return;
  // Only while the account is active, in one transaction: a deletion at the same moment can't leave a row behind (I54).
  await db.tx([
    { set: acc(a, "PROFILE"), values: { status: "active" }, when: { status: "active" } },
    { put: { ...row, ...(typeof p.name === "string" ? { name: p.name } : {}) }, create: true },
  ]);
}

// The directory (I54): every named active account but the caller and those that blocked the caller (BY# rows), and
// where the caller stands with each. A request from someone the caller blocked doesn't show. The home screen refreshes it:
// 90 per 10 minutes per account, its own counter, so it can't use up the budget of block or step-up. Never paged (MAX_DIR).
async function dirPeople(_: unknown, __: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`people#${c.acc}`, 600, 90))) return err(429, "rate_limited");
  const mine = `ACC#${c.acc}`;
  const [rows, fr, blk, by] = await Promise.all([db.query("DIR", "A#", MAX_DIR), db.query(mine, "FR#"), db.query(mine, "BLK#"), db.query(mine, "BY#")]);
  const blocked = new Set(blk.map((r) => r.sk.slice(4)));
  const hidden = new Set([c.acc, ...by.map((r) => r.sk.slice(3))]);
  const st = new Map(fr.map((r) => [r.sk.slice(3), r.st]));
  const rel = (a: string) => (st.get(a) === "ok" ? "friend" : st.get(a) === "sent" ? "sent" : st.get(a) === "in" && !blocked.has(a) ? "received" : "none");
  const people = rows
    .filter((r) => !r.off && !hidden.has(String(r.acc)))
    // A row without a name yet, or one that no longer passes DirEntry, is left out, not the whole list.
    .flatMap((r) => DirEntry.safeParse({ acc: r.acc, handle: r.handle, name: r.name }).data ?? [])
    .map((e) => ({ ...e, rel: rel(e.acc) }));
  return ok({ people });
}

// Accepts an open request to the caller; anything else is a 404.
async function friendAccept(i: In<typeof C.FriendReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  const mine = await db.get(friendKey(c.acc, i.acc));
  if (mine?.st === "ok") return ok();
  if (mine?.st !== "in") return err(404, "not_found");
  await db.tx(friends(c.acc, i.acc));
  return ok();
}

/**
 * Message requests: in a 1:1 made since then, the first message to someone goes through; the next ones wait until
 * they accept or answer. A call, a receipt or anything else can't come before that. Returns the rows to write with the
 * send, or null when the sender has to wait. The server can't read a message, so an answer is any normal send, or a ring.
 */
async function requestOps(db: Store, me: string, peer: string, app: { quiet?: boolean; ring?: boolean; to?: string[] }): Promise<TxOp[] | null> {
  const st = (await db.get(friendKey(me, peer)))?.st;
  if (st === "ok") return [];
  if (st === "in") return app.to ? null : app.quiet && !app.ring ? [] : friends(me, peer); // a receipt (quiet) is not an answer
  if (st || app.quiet || app.ring || app.to) return null;
  return [{ put: { ...friendKey(me, peer), st: "sent" }, create: true }, { put: { ...friendKey(peer, me), st: "in" }, create: true }];
}

// The members of a group the caller is in (404 otherwise, I5); 60 per account per hour.
async function dirGroup(i: In<typeof C.GrpReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`dirg#${c.acc}`, 3600, 60))) return err(429, "rate_limited");
  const ch = await chatOf(db, i.grp, c.acc);
  if (!ch) return err(404, "not_found");
  const members = await profiles(db, ch.r ? strs(ch.m.accs) : ch.accs);
  if (!members.length) return err(404, "not_found");
  return ok(ch.r ? { members, room: { id: String(ch.m.room), admins: strs(ch.r.admins) } } : { members });
}

/** Takes one one-time KeyPackage (single-use delete), else reads the last-resort one, which stays. */
async function claim(db: Store, dev: string): Promise<string | undefined> {
  for (const k of await db.query(`DEV#${dev}`, "KP#")) {
    const got = await db.del({ pk: k.pk, sk: k.sk });
    if (got) return String(got.kp);
  }
  const lr = await db.get({ pk: `DEV#${dev}`, sk: "KPL" });
  return lr && String(lr.kp);
}

/** Deletes a group's rows. The other member's MEM row goes too, so the chat is gone for both. */
async function dropGroup(db: Store, grp: string, m: Item) {
  await db.tx([{ del: meta(grp) }, ...(m.accs as string[]).map((a): TxOp => ({ del: acc(a, `MEM#${grp}`) }))]);
}

// One live 1:1 per pair (DM#). 10 per hour and 30 per day per account; 3 restarts per pair per day. A restart replaces
// the group. The creator gets every member's profile and one KeyPackage per device but its own.
async function chatCreate(i: In<typeof C.ChatCreateReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (i.peer === c.acc) return err(404, "not_found");
  if (await limited(db, window(`chat#${c.acc}`, 3600, 10), window(`chatd#${c.acc}`, DAY, 30))) return err(429, "rate_limited");
  const [me, peer] = await Promise.all([profile(db, c.acc), profile(db, i.peer)]);
  // Someone who blocked you looks like an unknown account.
  if (!me || !peer || (await blocks(db, i.peer, c.acc))) return err(404, "not_found");
  const members = [me, peer];
  const key = dmKey(c.acc, i.peer);
  const dm = await db.get(key);
  if (dm && !i.restart) return ok({ grp: String(dm.grp), created: false, members, kps: [] });
  if (dm && (await limited(db, window(`rs#${key.pk}`, DAY, 3)))) return err(429, "rate_limited");

  const devs = devsOf(members);
  const kps = [];
  for (const d of devs.filter((d) => d.dev !== c.dev)) {
    const kp = await claim(db, d.dev);
    if (!kp) return err(409, "no_keys");
    kps.push({ ...d, kp });
  }
  const grp = newId();
  const expiresAt = nowSec() + TTL;
  const accs = [c.acc, i.peer];
  // `fr`: message requests apply. Chats from before that keep working; a restart keeps what its chat had.
  const old = dm && (await db.get(meta(String(dm.grp))));
  const fr = old ? old.fr === true : true;
  const done = await db.tx([
    { put: { ...meta(grp), accs, devs, dm: key.pk, fr, expiresAt } },
    ...accs.map((a): TxOp => ({ put: { ...acc(a, `MEM#${grp}`), dm: key.pk, expiresAt } })),
    // A restart replaces exactly the group it saw: two restarts at once can't split the chat (one loses, uses the other).
    dm ? { set: key, values: { grp, expiresAt }, when: { grp: dm.grp } } : { put: { ...key, grp, expiresAt }, create: true },
  ]);
  if (!done) {
    // Lost a race with the peer's create: use theirs. (The packages claimed here are spent; the peer refills.)
    const won = await db.get(key);
    return won ? ok({ grp: String(won.grp), created: false, members, kps: [] }) : err(409, "conflict");
  }
  if (old) await dropGroup(db, String(dm!.grp), old);
  return ok({ grp, created: true, members, kps });
}

// ---- groups ----
// A room is the membership truth. Its MLS group never changes members: any change (an add, a remove, a leave, a
// member's device added, recovered or removed) makes a new group with every live device ("rekey"), exactly like a 1:1
// restart. Sends to a group that no longer matches its room get 409 members_changed, so a message never goes out under
// a stale member set.

/** One KeyPackage for every device but the caller's, or undefined if one has none left. */
async function claimAll(db: Store, devs: Dev[], me: string) {
  const kps = [];
  for (const d of devs.filter((d) => d.dev !== me)) {
    const kp = await claim(db, d.dev);
    if (!kp) return undefined;
    kps.push({ ...d, kp });
  }
  return kps;
}

/**
 * A new MLS group for the room, only when the current one is no use: none yet, made for an older membership
 * or device set, its Welcome never came (2 minutes), or this device was in it and could not read its Welcome
 * (`broken`, 3 per member per room per day). Otherwise the current group is the answer, so a member can't burn the
 * room's rekey budget with no-op rekeys, and concurrent rekeys can't split it (one wins).
 */
async function rekeyRoom(db: Store, c: Ctx, room: string, broken = false) {
  const r = await db.get(roomKey(room));
  if (!r || !strs(r.accs).includes(c.acc)) return err(404, "not_found");
  const members = await profiles(db, strs(r.accs));
  const admins = strs(r.admins);
  const seen = String(r.grp);
  const cur = seen ? await db.get(meta(seen)) : undefined;
  const fresh = !!cur && cur.ver === r.ver && cur.stamp === r.stamp;
  const stuck = !!cur && !cur.welcomed && nowSec() - Number(cur.at) >= STUCK;
  const unreadable = broken && !!cur?.welcomed && (cur.devs as Dev[]).some((d) => d.dev === c.dev);
  if (fresh && !stuck && !unreadable) return ok({ grp: seen, created: false, members, kps: [], room, admins });
  if (unreadable && (await limited(db, window(`rkb#${room}#${c.acc}`, DAY, 3)))) return err(429, "rate_limited");
  if (members.length < 2 || !members.some((p) => p.acc === c.acc)) return err(409, "alone");
  if (await limited(db, window(`rk#${room}`, DAY, 30), window(`rka#${c.acc}`, 3600, 30))) return err(429, "rate_limited");
  const devs = devsOf(members);
  const kps = await claimAll(db, devs, c.dev);
  if (!kps) return err(409, "no_keys");
  const grp = newId();
  const expiresAt = nowSec() + TTL;
  const done = await db.tx([
    // ver and stamp say which membership and device sets this group was made for (send compares them, O(1) reads).
    { put: { ...meta(grp), accs: members.map((p) => p.acc), devs, room, by: c.dev, at: nowSec(), ver: r.ver, stamp: r.stamp, expiresAt } },
    { set: roomKey(room), values: { grp, expiresAt }, when: { grp: seen } },
  ]);
  if (!done) {
    const won = await db.get(roomKey(room));
    return won ? ok({ grp: String(won.grp), created: false, members, kps: [], room, admins }) : err(404, "not_found");
  }
  if (seen) await db.del(meta(seen));
  return ok({ grp, created: true, members, kps, room, admins });
}

// 5 per hour and 20 per day per account. Every account must be active; the caller becomes the only admin.
async function groupCreate(i: In<typeof C.GroupCreateReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`grpc#${c.acc}`, 3600, 5), window(`grpcd#${c.acc}`, DAY, 20))) return err(429, "rate_limited");
  if (i.accs.includes(c.acc) || (await profiles(db, i.accs)).length !== i.accs.length || (await anyBlocks(db, i.accs, c.acc)))
    return err(404, "not_found");
  const room = newId();
  const accs = [c.acc, ...i.accs];
  const expiresAt = nowSec() + TTL;
  await db.tx([
    { put: { ...roomKey(room), grp: "", accs, admins: [c.acc], ver: 0, stamp: "", expiresAt }, create: true },
    ...accs.map((a): TxOp => ({ put: { ...acc(a, `ROOM#${room}`), expiresAt } })),
  ]);
  return rekeyRoom(db, c, room);
}

/**
 * Changes a room's members and admins in one transaction, conditional on its version (two edits can't interleave).
 * The last admin leaving makes the longest-standing member admin; the last member leaving deletes the room.
 */
async function changeRoom(db: Store, r: Item, add: string[], remove: string[], promote: string[], by?: string) {
  const room = r.pk.slice(5);
  const accs = [...strs(r.accs).filter((a) => !remove.includes(a)), ...add.filter((a) => !strs(r.accs).includes(a))];
  if (accs.length > MAX_GROUP) return err(409, "too_many");
  if ((await profiles(db, add)).length !== add.length || (by && (await anyBlocks(db, add, by)))) return err(404, "not_found");
  const admins = [...new Set([...strs(r.admins), ...promote])].filter((a) => accs.includes(a));
  if (!admins.length && accs.length) admins.push(accs[0]!);
  const expiresAt = nowSec() + TTL;
  const gone = remove.filter((a) => strs(r.accs).includes(a)).map((a): TxOp => ({ del: acc(a, `ROOM#${room}`) }));
  const ops: TxOp[] = accs.length
    ? [
        { set: roomKey(room), values: { accs, admins, ver: Number(r.ver) + 1 }, when: { ver: r.ver } },
        ...add.filter((a) => !strs(r.accs).includes(a)).map((a): TxOp => ({ put: { ...acc(a, `ROOM#${room}`), expiresAt } })),
        ...gone,
      ]
    : [{ del: roomKey(room) }, ...gone, ...(r.grp ? [{ del: meta(String(r.grp)) }] : [])];
  return (await db.tx(ops)) ? ok() : err(409, "conflict");
}

// Admins only; 30 changes per hour per account. The caller then rekeys (or the next send asks for it).
async function groupEdit(i: In<typeof C.GroupEditReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`grpe#${c.acc}`, 3600, 30))) return err(429, "rate_limited");
  const r = await db.get(roomKey(i.room));
  if (!r || !strs(r.accs).includes(c.acc)) return err(404, "not_found");
  if (!strs(r.admins).includes(c.acc)) return err(403, "not_admin");
  if (i.admins.some((a) => !strs(r.accs).includes(a) && !i.add.includes(a))) return err(400, "bad_input");
  return changeRoom(db, r, i.add, i.remove, i.admins, c.acc);
}

// Anyone may leave; shares the edit counter.
async function groupLeave(i: In<typeof C.RoomReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`grpe#${c.acc}`, 3600, 30))) return err(429, "rate_limited");
  const r = await db.get(roomKey(i.room));
  if (!r || !strs(r.accs).includes(c.acc)) return err(404, "not_found");
  return changeRoom(db, r, [], [c.acc], []);
}

// Block or unblock any account id (an unknown one is harmless). Counted by the default session limit.
// At most MAX_BLOCKS per account (the rows have no TTL).
async function block(i: In<typeof C.BlockReq>, _: unknown, c: Ctx) {
  if (i.acc === c.acc) return err(400, "bad_input");
  const db = await deps.store();
  if (i.on && (await db.query(`ACC#${c.acc}`, "BLK#", MAX_BLOCKS)).length >= MAX_BLOCKS) return err(409, "too_many");
  // BY# (the reverse row, for the directory) is written and deleted in the same transaction (I54).
  const blk = acc(c.acc, `BLK#${i.acc}`);
  const by = acc(i.acc, `BY#${c.acc}`);
  await db.tx(i.on ? [{ put: { ...blk } }, { put: { ...by } }] : [{ del: blk }, { del: by }]);
  return ok();
}

async function groupRekey(i: In<typeof C.GroupRekeyReq>, _: unknown, c: Ctx) {
  return rekeyRoom(await deps.store(), c, i.room, i.broken === true);
}

/**
 * Write budget (I13): the table has 25 provisioned WCU. One KB of ciphertext costs about 9 WCU over its life
 * (up to 3 mailbox rows, doubled in a transaction, then deleted by acks). Sends are weighed in KB units:
 * 40 per minute and 600 per hour per account, 150 per minute for everyone together (about 22 WCU/s at worst, burst
 * credit above that). A normal message is 1 unit, a 1:1 Welcome 2 to 3.
 */
const SEND_UNITS = { min: 40, hour: 600, all: 150 };
const units = (ct: string) => Math.ceil(ct.length / 1024);
/**
 * Group fan-out: one unit per recipient device, about 2 WCU over its life (the reference row and its ack).
 * Its own windows, so a full group (199 other devices) can send: 400 per minute and 4,000 per hour per account,
 * 600 per minute for everyone (about 20 WCU/s at worst).
 */
const FAN = { min: 400, hour: 4000, all: 600 };
/**
 * Call signaling sent `to` single devices, in KB units: its own windows, so a call doesn't spend the chat's,
 * with hourly and daily caps (anything can be sent `to`). Everyone's per-minute KB stays inside the write budget
 * together with `sendkb#all` (150 + 90 units ≈ 24 WCU/s at worst, of 25 provisioned).
 */
const CALL = { min: 30, unitsMin: 120, unitsHour: 1200, unitsDay: 3000, all: 90 };
/** Rings (I46): per account per 10 minutes and per day, and one per chat per 30 s. */
const RING = { tenMin: 6, day: 30, chat: 30 };
/** Group Welcomes in KB: 2,000 per hour per account (about 5 full-group rekeys), 600 per minute for everyone. */
const WELCOME = { hour: 2000, all: 600 };
/** An inbox page stops at about 256 KB of ciphertext (64 RCU strongly consistent), and always holds at least one row. */
const INBOX_BYTES = 256 * 1024;

// 20 per minute and 300 per hour per account, plus the KB budget above (own counters). Membership from MEM# (404), the device set from
// the live device rows (409 members_changed). One mailbox row per member device but the sender's. A retried `mid` is
// answered from the SENT# row and delivers nothing twice.
async function chatSend(i: In<typeof C.ChatSendReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  // A group Welcome (up to MAX_WELCOME) is stored once and only its rekeyer may send it, once (checked below), so the
  // rekey limits bound it: it weighs at most 20 units here.
  const u = i.kind === "welcome" ? Math.min(units(i.ct), 20) : units(i.ct);
  const app = i.kind === "app" ? i : undefined;
  if (app?.ring && app.to) return err(400, "bad_request");
  const budget = app?.to
    ? [
        window(`call#${c.acc}`, 60, CALL.min),
        window(`callkb#${c.acc}`, 60, CALL.unitsMin, u),
        window(`callkbh#${c.acc}`, 3600, CALL.unitsHour, u),
        window(`callkbd#${c.acc}`, 86_400, CALL.unitsDay, u),
        window("callkb#all", 60, CALL.all, u),
      ]
    : [
        window(`send#${c.acc}`, 60, 20),
        window(`sendh#${c.acc}`, 3600, 300),
        window(`sendkb#${c.acc}`, 60, SEND_UNITS.min, u),
        window(`sendkbh#${c.acc}`, 3600, SEND_UNITS.hour, u),
        window("sendkb#all", 60, SEND_UNITS.all, u),
      ];
  if (await limited(db, ...budget)) return err(429, "rate_limited");
  const ch = await chatOf(db, i.grp, c.acc);
  if (!ch) return err(404, "not_found");
  const { m, r } = ch;
  if (app?.ring && (await limited(db, window(`ring#${c.acc}`, 600, RING.tenMin), window(`ringd#${c.acc}`, 86_400, RING.day), window(`ringc#${i.grp}#${c.acc}`, RING.chat, 1))))
    return err(429, "rate_limited");
  const sent = { pk: `DEV#${c.dev}`, sk: `SENT#${i.mid}` };
  const prior = await db.get(sent);
  if (prior && prior.done !== false) return ok({ id: String(prior.id) });
  // A Welcome is about 1 KB per device; a bigger one is refused, and it is weighed in full in its own windows.
  if (i.kind === "welcome" && (r ? m.by !== c.dev || i.mid !== i.grp || i.ct.length > 4096 + 2048 * (m.devs as Dev[]).length : i.mid !== i.grp || units(i.ct) > 20))
    return err(403, "forbidden"); // one Welcome per group (mid = grp), so it can't be a way around a message request (I55)
  if (r && i.kind === "welcome" && (await limited(db, window(`welkb#${c.acc}`, 3600, WELCOME.hour, units(i.ct)), window("welkb#all", 60, WELCOME.all, units(i.ct)))))
    return err(429, "rate_limited");
  // A group compares stamps (2 reads); a 1:1 reads its two members' devices.
  if (r ? r.grp !== i.grp || m.ver !== r.ver || m.stamp !== r.stamp : !sameDevs(devsOf(await profiles(db, ch.accs)), m.devs as Dev[]))
    return err(409, "members_changed");
  // A 1:1 peer who blocked the sender gets nothing; the send still looks delivered.
  const peer = r ? undefined : ch.accs.find((a) => a !== c.acc);
  const muted = peer !== undefined && (await blocks(db, peer, c.acc));
  let to = (m.devs as Dev[]).filter((d) => d.dev !== c.dev && !(muted && d.acc === peer));
  if (app?.to) {
    // Only current devices of the chat, never the sender's own (I45); a blocked 1:1 send still looks delivered.
    if (app.to.some((t) => t === c.dev || !(m.devs as Dev[]).some((d) => d.dev === t))) return err(409, "members_changed");
    to = to.filter((d) => app.to!.includes(d.dev));
  }
  const now = nowSec();
  let id: string;
  const request = peer !== undefined && app && m.fr === true ? await requestOps(db, c.acc, peer, app) : [];
  if (!request) return err(409, "request_pending");

  if (!r) {
    id = msgId();
    const ops: TxOp[] = to.map((d) => ({ put: { pk: `DEV#${d.dev}`, sk: `MSG#${id}`, grp: i.grp, kind: i.kind, ct: i.ct, expiresAt: now + TTL } }));
    ops.push(...request);
    ops.push({ put: { ...sent, id, expiresAt: now + DAY }, create: true });
    if (!(await db.tx(ops))) {
      const again = await db.get(sent);
      return again ? ok({ id: String(again.id) }) : err(409, "conflict");
    }
  } else {
    // A group: the fan-out is weighed too, then the body is stored once and each device gets a reference.
    // SENT# is written first with done: false, so a retry after a failure part-way rewrites the same id (receivers
    // drop ids they have seen) and a finished send is never delivered twice.
    if (!prior) {
      const n = to.length;
      if (await limited(db, window(`fan#${c.acc}`, 60, FAN.min, n), window(`fanh#${c.acc}`, 3600, FAN.hour, n), window("fan#all", 60, FAN.all, n)))
        return err(429, "rate_limited");
    }
    id = prior ? String(prior.id) : msgId();
    if (!prior && !(await db.put({ ...sent, id, done: false, expiresAt: now + DAY }, true))) return err(409, "conflict");
    await db.put({ pk: `GRP#${i.grp}`, sk: `M#${id}`, kind: i.kind, ct: i.ct, expiresAt: now + TTL });
    // ponytail: plain puts 25 at a time (1 WCU each, no 100-item transaction limit); BatchWrite if this gets hot.
    for (let n = 0; n < to.length; n += 25)
      await Promise.all(to.slice(n, n + 25).map((d) => db.put({ pk: `DEV#${d.dev}`, sk: `MSG#${id}`, grp: i.grp, kind: i.kind, ref: true, len: i.ct.length, expiresAt: now + TTL })));
    if (i.kind === "welcome") await db.set(meta(i.grp), { welcomed: true });
    await db.set(sent, { done: true });
  }
  if (app?.ring) {
    // A ring pushes "Incoming call" (I46), except to accounts that block the ringer (in a group too, I36).
    const accs = [...new Set(to.map((d) => d.acc).filter((a) => a !== c.acc))];
    const blockers = new Set((await Promise.all(accs.map(async (a) => ((await blocks(db, a, c.acc)) ? a : "")))).filter(Boolean));
    await notifyDevices(db, to, c.acc, "ring", blockers);
  } else await notifyDevices(db, to, c.acc, app?.quiet === true || !!app?.to || (!r && !app) ? "quiet" : "mail"); // a 1:1 Welcome doesn't push: its first message does
  // Sliding TTL (I4): a chat lives 30 days past its last send. Refreshed at most once a day.
  if (Number(m.expiresAt) < now + TTL - DAY) {
    const values = { expiresAt: now + TTL };
    if (r) {
      await db.tx([{ set: meta(i.grp), values }, { set: roomKey(String(m.room)), values }]);
      for (const a of ch.accs) await db.set(acc(a, `ROOM#${String(m.room)}`), values);
    } else
      await db.tx([
        { set: meta(i.grp), values },
        ...ch.accs.map((a): TxOp => ({ set: acc(a, `MEM#${i.grp}`), values })),
        { set: { pk: String(m.dm), sk: "-" }, values },
      ]);
  }
  return ok({ id });
}

// The device only from the token (I5); 90 per 10 minutes per device (a 10 s poll plus slack). Oldest first.
async function inbox(_: unknown, __: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`inbox#${c.dev}`, 600, 90))) return err(429, "rate_limited");
  const rows = await db.query(`DEV#${c.dev}`, "MSG#", INBOX_PAGE);
  // A group reference takes its body, read only once it fits the page (references carry the body's length), so a
  // page of big Welcomes costs one body's reads, not fifty. A reference whose body expired is dropped (nothing to deliver).
  const items = [];
  let size = 0;
  for (const r of rows) {
    // A reference without a usable length (written before lengths were stored) counts as the largest body.
    const len = r.ref ? Number(r.len) : String(r.ct).length;
    if ((size += Number.isFinite(len) && len >= 0 ? len : MAX_WELCOME) > INBOX_BYTES && items.length) break;
    const ct = r.ref ? (await db.get({ pk: `GRP#${String(r.grp)}`, sk: `M#${r.sk.slice(4)}` }))?.ct : r.ct;
    if (ct === undefined) {
      await db.del({ pk: r.pk, sk: r.sk });
      continue;
    }
    items.push({ id: r.sk.slice(4), grp: String(r.grp), kind: r.kind, ct: String(ct) });
  }
  return ok({ items });
}

// Deletes only this device's rows; an unknown id is a no-op. 90 per 10 minutes per device.
async function ack(i: In<typeof C.AckReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (await limited(db, window(`ack#${c.dev}`, 600, 90))) return err(429, "rate_limited");
  for (const id of i.ids) await db.del({ pk: `DEV#${c.dev}`, sk: `MSG#${id}` });
  return ok();
}

/** Device removal, recovery and deletion (I4): the device's KeyPackages, mailbox and send-dedup rows go. */
export async function sweepDevice(db: Store, dev: string) {
  await closeDevice(db, dev);
  for (const p of ["KP#", "KPL", "MSG#", "SENT#", "PUSHED", "PUSHRING"])
    for (const r of await db.query(`DEV#${dev}`, p)) await db.del({ pk: r.pk, sk: r.sk });
}

/** Account deletion: every chat of the account, for both members (I4). */
export async function sweepAccount(db: Store, a: string) {
  for (const mem of await db.query(`ACC#${a}`, "MEM#")) {
    const grp = mem.sk.slice(4);
    const m = await db.get(meta(grp));
    if (m) await dropGroup(db, grp, m);
    await db.tx([{ del: { pk: mem.pk, sk: mem.sk } }, { del: { pk: String(mem.dm), sk: "-" } }]);
  }
  // Groups: the account leaves each one (the others rekey on their next send).
  for (const row of await db.query(`ACC#${a}`, "ROOM#")) {
    for (let n = 0; n < 3; n++) {
      const r = await db.get(roomKey(row.sk.slice(5)));
      if (!r || !strs(r.accs).includes(a) || (await changeRoom(db, r, [], [a], [])).status !== 409) break;
    }
    await db.del({ pk: row.pk, sk: row.sk });
  }
  // Blocks this account made, with their BY# rows; then the BY# rows of blocks it received (the BLK# of others stay: they
  // name a dead id and match nothing).
  for (const row of await db.query(`ACC#${a}`, "BLK#"))
    await db.tx([{ del: { pk: row.pk, sk: row.sk } }, { del: acc(row.sk.slice(4), `BY#${a}`) }]);
  for (const row of await db.query(`ACC#${a}`, "BY#")) await db.del({ pk: row.pk, sk: row.sk });
  // Friendships and requests, both sides.
  for (const row of await db.query(`ACC#${a}`, "FR#")) await db.tx([{ del: { pk: row.pk, sk: row.sk } }, { del: friendKey(row.sk.slice(3), a) }]);
}

export const chatRoutes = {
  "keys/upload": keysUpload,
  "dir/handle": dirHandle,
  "dir/people": dirPeople,
  "friend/accept": friendAccept,
  "dir/group": dirGroup,
  "chat/create": chatCreate,
  "chat/send": chatSend,
  "group/create": groupCreate,
  "group/edit": groupEdit,
  "group/leave": groupLeave,
  "group/rekey": groupRekey,
  block,
  inbox,
  ack,
};
