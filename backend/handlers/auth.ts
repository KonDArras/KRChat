// auth Lambda: the anonymous routes. Invite check, signup (email code -> recovery words -> passkey + kcore keys),
// passkey login with a device-key signature, resume by device signature alone, and recovery with the 24 words plus an email code.
// Rows (single table): INV#<sha256(token)>, PEND#<id>, REC#<id>, CH#<challenge>, H#<handle>, EM#<hmac>,
// CRED#<credId>, ACC#<acc>/{PROFILE, DEV#<dev>, CHILD#<acc>, INV#<id>}. Raw emails and tokens are never stored (I24).
import type { z } from "zod";
import type * as S from "../../shared/auth.ts";
import { RESERVED_NAMES } from "../../shared/dir.ts";
import type * as A from "../../shared/arc.ts";
import { deps } from "../lib/deps.ts";
import { log } from "../lib/log.ts";
import { MAIL } from "../lib/mail.ts";
import { err, ok, router, window, type Ctx, type Out } from "../lib/handler.ts";
import { arksOf } from "../lib/arc.ts";
import {
  b64u,
  certMessage,
  codeHash,
  edVerify,
  indexHash,
  indexHashOfSha,
  unb64,
  inviteId,
  issueSession,
  newChallenge,
  newCode,
  newId,
  regOptions,
  authOptions,
  same,
  sessionMessage,
  sha256,
  takeChallenge,
  verifyAuth,
  verifyReg,
} from "../lib/kc.ts";
import { nowSec, type Item, type Store, type TxOp } from "../lib/store.ts";
import { devicesChanged, sweepDevice, dirRow } from "../lib/chat.ts";

type In<T extends z.ZodType> = z.infer<T>;
const DAY = 86_400;
const CODE_TTL = 15 * 60;
const RESERVED = new Set(RESERVED_NAMES);

const one = (pk: string) => ({ pk, sk: "-" });
/** A live invite whose inviter (if any) is still active: a disabled or deleted inviter's invites stop working. */
async function liveInvite(db: Store, id: string) {
  const inv = await db.get(one(`INV#${id}`));
  if (!inv || typeof inv.by !== "string") return inv;
  return (await db.get({ pk: `ACC#${inv.by}`, sk: "PROFILE" }))?.status === "active" ? inv : undefined;
}

/** At most 5 tries per code (I13), then the code must be checked. */
async function codeMatches(db: Store, scope: string, stored: unknown, storedExp: unknown, code: string): Promise<Out | null> {
  if (typeof stored !== "string" || typeof storedExp !== "number" || storedExp <= nowSec()) return err(404, "not_found");
  if (!(await db.incr([{ pk: `RL#att#${stored}`, sk: "-", limit: 5, ttl: CODE_TTL }]))) return err(429, "rate_limited");
  return same(await codeHash(scope, code), stored) ? null : err(400, "bad_code");
}

/** The new device's keys: the device cert by the identity key, and the device key over the registration challenge. */
function keysOk(pub: In<typeof S.Pub>, acc: string, dev: string, challenge: string, devSig: string) {
  return (
    edVerify(pub.identityPk, certMessage(acc, dev, pub.devicePk, pub.mlsPk), pub.deviceCert) &&
    edVerify(pub.devicePk, sessionMessage(acc, dev, challenge), devSig)
  );
}

const deviceRows = (acc: string, dev: string, pub: In<typeof S.Pub>, cred: NonNullable<Awaited<ReturnType<typeof verifyReg>>>): TxOp[] => [
  {
    put: { pk: `ACC#${acc}`, sk: `DEV#${dev}`, dev, devicePk: pub.devicePk, mlsPk: pub.mlsPk, deviceCert: pub.deviceCert, credId: cred.credId, createdAt: nowSec() },
    create: true,
  },
  { put: { pk: `CRED#${cred.credId}`, sk: "-", ...cred, acc, dev }, create: true },
];

async function inviteCheck(i: In<typeof S.InviteCheckReq>) {
  return (await liveInvite(await deps.store(), inviteId(i.invite))) ? ok() : err(404, "not_found");
}

async function signupStart(i: In<typeof S.SignupStartReq>) {
  const db = await deps.store();
  const inv = inviteId(i.invite);
  if (!(await liveInvite(db, inv))) return err(404, "not_found");
  // 10 starts per invite per day, counted before the taken checks: one invite can't be used to probe many emails
  if (!(await db.incr([window(`start#i#${inv}`, DAY, 10)]))) return err(429, "rate_limited");
  if (RESERVED.has(i.handle) || (await db.get(one(`H#${i.handle}`)))) return err(409, "handle_taken");
  const email = i.email.trim().toLowerCase();
  const emailH = await indexHash(email);
  if (await db.get(one(`EM#${emailH}`))) return err(409, "email_taken");
  // 3 signup mails per address per hour, 5 per invite per day (an invite can't be used to mail strangers in bulk)
  if (!(await db.incr([window(`em#${emailH}`, 3600, 3), window(`mail#i#${inv}`, DAY, 5)]))) return err(429, "rate_limited");
  const pendingId = newId();
  const code = newCode();
  await db.put({
    ...one(`PEND#${pendingId}`),
    inviteId: inv,
    handle: i.handle,
    emailH,
    emailCode: await codeHash(`${pendingId}|email`, code),
    emailCodeExp: nowSec() + CODE_TTL,
    expiresAt: nowSec() + 3600,
  });
  await deps.sendEmail({ to: email, ...MAIL.signup(code) });
  return ok({ pendingId });
}

async function emailVerify(i: In<typeof S.CodeReq>) {
  const db = await deps.store();
  const p = await db.get(one(`PEND#${i.pendingId}`));
  if (!p || !(await liveInvite(db, String(p.inviteId)))) return err(404, "not_found");
  const bad = await codeMatches(db, `${i.pendingId}|email`, p.emailCode, p.emailCodeExp, i.code);
  if (bad) return bad;
  // A retry keeps the ids: kcore may already have certified a device for them while the words were shown.
  const acc = typeof p.acc === "string" ? p.acc : newId();
  const dev = typeof p.dev === "string" ? p.dev : newId();
  await db.set(one(`PEND#${i.pendingId}`), { emailOk: true, acc, dev });
  return ok({ acc, dev });
}

// After the words are written down and confirmed (so nothing is committed before the user has them): a fresh
// 5-minute registration challenge. Never returns dev, which complete needs for the device cert.
export const REG_PER_PENDING = 5; // an hour
async function signupPasskey(i: In<typeof S.PendingReq>) {
  const db = await deps.store();
  const p = await db.get(one(`PEND#${i.pendingId}`));
  if (!p || p.emailOk !== true || typeof p.acc !== "string" || !(await liveInvite(db, String(p.inviteId)))) return err(404, "not_found");
  if (!(await db.incr([window(`reg#p#${i.pendingId}`, 3600, REG_PER_PENDING)]))) return err(429, "rate_limited");
  const challenge = await newChallenge(db, { kind: "reg", pendingId: i.pendingId });
  return ok({ options: regOptions(challenge, p.acc, String(p.handle)) });
}

async function signupComplete(i: In<typeof S.SignupCompleteReq>) {
  const db = await deps.store();
  const ch = await takeChallenge(db, i.credential.response.clientDataJSON);
  const p = await db.get(one(`PEND#${i.pendingId}`));
  if (!ch || ch.kind !== "reg" || ch.pendingId !== i.pendingId || !p || p.emailOk !== true) return err(404, "not_found");
  const { acc, dev } = p;
  if (typeof acc !== "string" || typeof dev !== "string") return err(404, "not_found");
  const cred = await verifyReg(i.credential, ch.challenge);
  if (!cred || !keysOk(i.pub, acc, dev, ch.challenge, i.devSig)) return err(400, "bad_input");
  const invite = await liveInvite(db, String(p.inviteId));
  if (!invite) return err(404, "not_found");
  const by = typeof invite.by === "string" ? invite.by : null;
  const now = nowSec();
  const profile: Item = {
    pk: `ACC#${acc}`,
    sk: "PROFILE",
    handle: p.handle,
    status: "active",
    gen: 1,
    isAdmin: invite.admin === true,
    invitedBy: by,
    createdAt: now,
    quota: 5,
    identityPk: i.pub.identityPk,
    emailH: p.emailH,
    backupId: i.backup.id,
    backupAuthHash: b64u(sha256(i.backup.auth)),
    backup: i.backup.data,
  };
  const done = await db.tx([
    { del: one(`INV#${p.inviteId}`), mustExist: true }, // the invite is consumed here and only here
    ...(by ? [{ del: { pk: `ACC#${by}`, sk: `INV#${p.inviteId}` } }, { put: { pk: `ACC#${by}`, sk: `CHILD#${acc}`, createdAt: now } }] : []),
    { put: { ...one(`H#${p.handle}`), acc }, create: true },
    { put: { ...one(`EM#${p.emailH}`), acc }, create: true },
    { put: dirRow(String(p.handle), acc) },
    { put: profile, create: true },
    ...deviceRows(acc, dev, i.pub, cred),
    { del: one(`PEND#${i.pendingId}`) },
  ]);
  if (!done) return err(409, "conflict");
  return ok(await issueSession(acc, dev, 1));
}

async function loginBegin() {
  const db = await deps.store();
  return ok({ options: authOptions(await newChallenge(db, { kind: "auth" })) });
}

// Passkey (discoverable) AND this device's key over the same challenge: a synced passkey alone is not enough.
async function loginFinish(i: In<typeof S.LoginFinishReq>) {
  const db = await deps.store();
  const ch = await takeChallenge(db, i.credential.response.clientDataJSON);
  if (!ch || ch.kind !== "auth") return err(401, "unauthorized");
  const cred = await verifyAuth(db, i.credential, ch.challenge);
  if (!cred) return err(401, "unauthorized");
  const [profile, device] = await Promise.all([db.get({ pk: `ACC#${cred.acc}`, sk: "PROFILE" }), db.get({ pk: `ACC#${cred.acc}`, sk: `DEV#${i.dev}` })]);
  if (!profile || profile.status !== "active" || !device) return err(401, "unauthorized");
  if (!edVerify(String(device.devicePk), sessionMessage(cred.acc, i.dev, ch.challenge), i.devSig)) return err(401, "unauthorized");
  return ok(await issueSession(cred.acc, i.dev, Number(profile.gen)));
}

// Stay logged in: no passkey. begin reads nothing (same answer for any acc/dev, so nothing to enumerate) and files a
// single-use 5-minute CH# row of kind "resume". finish takes it (conditional delete), reads acc and dev from the ROW only,
// and needs an active account, a live device row and this device's signature. Every miss is 401.
async function resumeBegin(i: In<typeof S.ResumeBeginReq>) {
  return ok({ challenge: await newChallenge(await deps.store(), { kind: "resume", acc: i.acc, dev: i.dev }) });
}

async function resumeFinish(i: In<typeof S.ResumeFinishReq>) {
  const db = await deps.store();
  const ch = await db.del(one(`CH#${i.challenge}`), { kind: "resume" }); // only a resume row is taken: a login challenge is not burned
  if (!ch || Number(ch.expiresAt) <= nowSec()) return err(401, "unauthorized"); // I4 read filter
  const acc = String(ch.acc);
  const dev = String(ch.dev);
  const [profile, device] = await Promise.all([db.get({ pk: `ACC#${acc}`, sk: "PROFILE" }), db.get({ pk: `ACC#${acc}`, sk: `DEV#${dev}` })]);
  if (!profile || profile.status !== "active" || !device) return err(401, "unauthorized");
  if (!edVerify(String(device.devicePk), sessionMessage(acc, dev, i.challenge), i.sig)) return err(401, "unauthorized");
  return ok(await issueSession(acc, dev, Number(profile.gen)));
}

// Same answer, and the same time, whether or not the address has an account (no enumeration); mail goes only to known
// addresses. The SES call is awaited (a Lambda may freeze before a fire-and-forget send), so every answer is padded.
async function recoverStart(i: In<typeof S.RecoverStartReq>) {
  const t0 = Date.now();
  try {
    return await recoverStartInner(i);
  } finally {
    await new Promise((r) => setTimeout(r, Math.max(0, deps.recoverMinMs - (Date.now() - t0))));
  }
}

async function recoverStartInner(i: In<typeof S.RecoverStartReq>) {
  const t0 = Date.now();
  const db = await deps.store();
  const email = i.email.trim().toLowerCase();
  const emailH = await indexHash(email);
  const recoveryId = newId();
  // Its own counter: signup attempts with someone's address can't use up their recovery mails.
  if (!(await db.incr([window(`rec#${emailH}`, 3600, 3)]))) return ok({ recoveryId });
  const acc = (await db.get(one(`EM#${emailH}`)))?.acc;
  const code = newCode();
  await db.put({
    ...one(`REC#${recoveryId}`),
    ...(typeof acc === "string" ? { acc } : {}),
    code: await codeHash(`${recoveryId}|recover`, code),
    codeExp: nowSec() + CODE_TTL,
    expiresAt: nowSec() + 3600,
  });
  if (typeof acc === "string") {
    // A failed or slow send must look like the no-account path: capped below the padding, errors only logged as a code.
    const send = deps.sendEmail({ to: email, ...MAIL.recover(code) });
    const cap = new Promise((_, no) => setTimeout(() => no(new Error("slow")), deps.recoverMinMs * 0.8));
    await Promise.race([send, cap]).catch(() => log({ route: "auth/recover/start", status: 200, code: "mail_failed", ms: Date.now() - t0 }));
  }
  return ok({ recoveryId });
}

// I26: the backup leaves only with the email code AND proof of HKDF(code, "kara/backup-auth/v1"). Any miss is 404.
async function recoverFetch(i: In<typeof S.RecoverFetchReq>) {
  const db = await deps.store();
  const r = await db.get(one(`REC#${i.recoveryId}`));
  if (!r) return err(404, "not_found");
  const bad = await codeMatches(db, `${i.recoveryId}|recover`, r.code, r.codeExp, i.code);
  if (bad) return bad.status === 400 ? err(404, "not_found") : bad;
  const acc = typeof r.acc === "string" ? r.acc : "";
  const p = acc ? await db.get({ pk: `ACC#${acc}`, sk: "PROFILE" }) : undefined;
  const proofOk =
    !!p && p.status === "active" && same(i.backupId, String(p.backupId)) && same(b64u(sha256(i.backupAuth)), String(p.backupAuthHash));
  if (!p || !proofOk) return err(404, "not_found");
  const dev = newId();
  await db.set(one(`REC#${i.recoveryId}`), { verified: true, dev });
  const challenge = await newChallenge(db, { kind: "reg", recoveryId: i.recoveryId });
  return ok({ backup: String(p.backup), acc, dev, options: regOptions(challenge, acc, String(p.handle)), arks: await arksOf(db, acc) });
}

// The new device replaces every other one: their device and passkey rows go, and the generation bump kills their tokens.
async function recoverComplete(i: In<typeof S.RecoverCompleteReq>) {
  const db = await deps.store();
  const ch = await takeChallenge(db, i.credential.response.clientDataJSON);
  const r = await db.get(one(`REC#${i.recoveryId}`));
  if (!ch || ch.kind !== "reg" || ch.recoveryId !== i.recoveryId || !r || r.verified !== true) return err(404, "not_found");
  const acc = String(r.acc);
  const dev = String(r.dev);
  const p = await db.get({ pk: `ACC#${acc}`, sk: "PROFILE" });
  if (!p || p.status !== "active" || !same(i.pub.identityPk, String(p.identityPk))) return err(404, "not_found");
  const cred = await verifyReg(i.credential, ch.challenge);
  if (!cred || !keysOk(i.pub, acc, dev, ch.challenge, i.devSig)) return err(400, "bad_input");
  const old = await db.query(`ACC#${acc}`, "DEV#");
  const gen = Number(p.gen) + 1;
  const done = await db.tx([
    ...old.flatMap((d): TxOp[] => [{ del: { pk: d.pk, sk: d.sk } }, { del: one(`CRED#${d.credId}`) }]),
    ...deviceRows(acc, dev, i.pub, cred),
    // dver moves with every device-set change, so a link completing at the same moment fails (2 devices, I37).
    { set: { pk: `ACC#${acc}`, sk: "PROFILE" }, values: { gen, dver: Number(p.dver ?? 0) + 1 }, when: { dver: p.dver ?? null } },
    { del: one(`REC#${i.recoveryId}`), mustExist: true },
  ]);
  if (!done) return err(409, "conflict");
  for (const d of old) await sweepDevice(db, String(d.dev)); // chats see members_changed and restart
  await devicesChanged(db, acc);
  return ok(await issueSession(acc, dev, gen));
}

// ---- second device by 4 words (I37) ----
// The new device files its offer and SPAKE2 msgA under word 1's index (LINK#<nameplate>, 10 minutes). The server never
// sees the words; the reply (certificate and sealed archive key) is a box under the SPAKE2 key, opaque here. Only the
// holder of `poll` (its hash is stored) can read the approval and finish.
export const LINK_TTL = 600;
const linkKey = (lookup: number) => one(`LINK#${lookup}`);
const pollOk = (l: Item | undefined, poll: string): l is Item => !!l && same(b64u(sha256(poll)), String(l.pollH));

async function linkStart(i: In<typeof S.LinkStartReq>) {
  const db = await deps.store();
  const dev = newId();
  const { lookup, poll, ...offer } = i;
  const put = { ...linkKey(lookup), ...offer, pollH: b64u(sha256(poll)), dev, approved: false, expiresAt: nowSec() + LINK_TTL };
  return (await db.put(put, true)) ? ok({ dev }) : err(409, "conflict"); // a nameplate in use: new words
}

// The new device polls (every 15 s, 10 minutes: within the per-IP limits). 60 tries per link per 10 minutes, counted per
// poll secret: someone who knows only word 1 can't use up the real device's tries (nameplates are reused).
async function linkPoll(i: In<typeof S.LinkPollReq>) {
  const db = await deps.store();
  if (!(await db.incr([window(`lp#${i.lookup}#${b64u(sha256(i.poll)).slice(0, 16)}`, LINK_TTL, 60)]))) return err(429, "rate_limited");
  const l = await db.get(linkKey(i.lookup));
  if (!pollOk(l, i.poll)) return err(404, "not_found");
  if (l.approved !== true) return ok({ ready: false });
  const acc = String(l.acc);
  const p = await db.get({ pk: `ACC#${acc}`, sk: "PROFILE" });
  if (!p || p.status !== "active" || Number(p.gen) !== Number(l.gen)) return err(404, "not_found"); // recovered since: void
  const challenge = await newChallenge(db, { kind: "reg", link: i.lookup });
  return ok({
    ready: true,
    acc,
    dev: String(l.dev),
    identityPk: String(p.identityPk),
    msgB: String(l.msgB),
    sealed: String(l.sealed),
    options: regOptions(challenge, acc, String(p.handle)),
  });
}

// The new device's passkey, its keys exactly as offered and certified, its device-key signature; 2 devices at most.
async function linkComplete(i: In<typeof S.LinkCompleteReq>) {
  const db = await deps.store();
  const ch = await takeChallenge(db, i.credential.response.clientDataJSON);
  const l = await db.get(linkKey(i.lookup));
  if (!ch || ch.kind !== "reg" || ch.link !== i.lookup || !pollOk(l, i.poll) || l.approved !== true) return err(404, "not_found");
  const acc = String(l.acc);
  const dev = String(l.dev);
  const p = await db.get({ pk: `ACC#${acc}`, sk: "PROFILE" });
  if (!p || p.status !== "active" || Number(p.gen) !== Number(l.gen)) return err(404, "not_found");
  // keysOk then checks the certificate under that identity key (the server first sees it here).
  const asOffered = same(i.pub.identityPk, String(p.identityPk)) && same(i.pub.devicePk, String(l.devicePk)) && same(i.pub.mlsPk, String(l.mlsPk));
  const cred = asOffered ? await verifyReg(i.credential, ch.challenge) : null;
  if (!cred || !keysOk(i.pub, acc, dev, ch.challenge, i.devSig)) return err(400, "bad_input");
  if ((await db.query(`ACC#${acc}`, "DEV#")).length >= 2) return err(409, "too_many");
  const done = await db.tx([
    ...deviceRows(acc, dev, i.pub, cred),
    { set: { pk: `ACC#${acc}`, sk: "PROFILE" }, values: { dver: Number(p.dver ?? 0) + 1 }, when: { dver: p.dver ?? null, gen: p.gen, status: "active" } },
    { del: linkKey(i.lookup), mustExist: true },
  ]);
  if (!done) return err(409, "conflict");
  await devicesChanged(db, acc); // every chat rekeys or restarts to include the new device
  return ok(await issueSession(acc, dev, Number(p.gen)));
}

// ---- contacts ----
// A session route here because only this Lambda reads the pepper (I11). The hashes are matched in memory and never
// stored or logged. 3 calls and 1,000 hashes a day per account. An account that blocked the caller is not found.
async function contactsMatch(i: In<typeof A.ContactsMatchReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await db.incr([window(`cm#${c.acc}`, DAY, 3), window(`cmh#${c.acc}`, DAY, 1000, i.hashes.length)]))) return err(429, "rate_limited");
  const matches: { acc: string; handle: string }[] = [];
  const match = async (h: string) => {
    const acc = (await db.get(one(`EM#${await indexHashOfSha(unb64(h))}`)))?.acc;
    if (typeof acc !== "string" || acc === c.acc || matches.some((m) => m.acc === acc)) return;
    const [p, blk] = await Promise.all([db.get({ pk: `ACC#${acc}`, sk: "PROFILE" }), db.get({ pk: `ACC#${acc}`, sk: `BLK#${c.acc}` })]);
    if (p?.status === "active" && !blk && !matches.some((m) => m.acc === acc)) matches.push({ acc, handle: String(p.handle) });
  };
  for (let k = 0; k < i.hashes.length; k += 8) await Promise.all(i.hashes.slice(k, k + 8).map(match)); // 8 at a time: the table has 25 RCU
  return ok({ matches });
}

export const routes = {
  "contacts/match": contactsMatch,
  "link/start": linkStart,
  "link/poll": linkPoll,
  "link/complete": linkComplete,
  "invite/check": inviteCheck,
  "signup/start": signupStart,
  "signup/email/verify": emailVerify,
  "signup/passkey": signupPasskey,
  "signup/complete": signupComplete,
  "login/begin": loginBegin,
  "login/finish": loginFinish,
  "resume/begin": resumeBegin,
  "resume/finish": resumeFinish,
  "recover/start": recoverStart,
  "recover/fetch": recoverFetch,
  "recover/complete": recoverComplete,
};
export const handler = router("auth", routes);
