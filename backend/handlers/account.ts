// account Lambda: session routes. Step-up challenges, invites, devices
// and account deletion. The caller (ctx) comes from requireDevice: token, account status, generation and device
// row all checked against the database.
import type { z } from "zod";
import type * as S from "../../shared/auth.ts";
import type * as C from "../../shared/chat.ts";
import type * as D from "../../shared/dir.ts";
import { vapidPublic } from "../lib/notify.ts";
import { deps } from "../lib/deps.ts";
import { err, ok, router, window, type Ctx } from "../lib/handler.ts";
import { authOptions, inviteId, issueSession, newChallenge, newId, stepUpOk } from "../lib/kc.ts";
import { nowSec, type TxOp } from "../lib/store.ts";
import { chatRoutes, devicesChanged, ensureListed, keyStatus, sweepAccount, sweepDevice } from "../lib/chat.ts";
import { arcRoutes, sweepArchive } from "../lib/arc.ts";
import { fileRoutes } from "../lib/files.ts";
import { callRoutes } from "../lib/calls.ts";

type In<T extends z.ZodType> = z.infer<T>;
const INVITE_TTL = 7 * 86_400;
/** The admin has no quota; 100 outstanding is only a sanity bound. */
export const ADMIN_QUOTA = 100;
const accKey = (acc: string, sk: string) => ({ pk: `ACC#${acc}`, sk });
const quotaOf = (c: Ctx) => (c.profile.isAdmin === true ? ADMIN_QUOTA : Number(c.profile.quota ?? 5));

async function me(_: unknown, __: unknown, c: Ctx) {
  const db = await deps.store();
  const devs = await db.query(`ACC#${c.acc}`, "DEV#");
  await ensureListed(db, c.profile, c.acc);
  return ok({
    keys: await keyStatus(db, c.dev),
    vapid: await vapidPublic(),
    push: typeof devs.find((d) => d.dev === c.dev)?.push === "string",
    handle: c.profile.handle,
    ...(typeof c.profile.name === "string" ? { name: c.profile.name } : {}),
    isAdmin: c.profile.isAdmin === true,
    devices: devs.map((d) => ({ dev: String(d.dev), createdAt: Number(d.createdAt), current: d.dev === c.dev })),
  });
}

// The display name, plaintext (I1 exception), in PROFILE and the DIR row in one tx. 5 changes a day per account.
// No TTL on either (I4 exception); an account that is not active (disabled meanwhile) gets 409 and no DIR row.
async function setName(i: In<typeof D.NameReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await db.incr([window(`name#${c.acc}`, 86_400, 5)]))) return err(429, "rate_limited");
  const done = await db.tx([
    { set: accKey(c.acc, "PROFILE"), values: { name: i.name }, when: { status: "active" } },
    { put: { pk: "DIR", sk: `A#${c.acc}`, acc: c.acc, handle: c.profile.handle, name: i.name } },
  ]);
  return done ? ok() : err(409, "conflict");
}

async function stepupBegin(_: unknown, __: unknown, c: Ctx) {
  const db = await deps.store();
  const devs = await db.query(`ACC#${c.acc}`, "DEV#"); // each device row names its passkey (credId)
  return ok({ options: authOptions(await newChallenge(db, { kind: "stepup", acc: c.acc }), devs) });
}

async function invitesList(_: unknown, __: unknown, c: Ctx) {
  const rows = await (await deps.store()).query(`ACC#${c.acc}`, "INV#");
  return ok({
    outstanding: rows.length,
    quota: quotaOf(c),
    invites: rows.slice(0, 100).map((r) => ({ id: r.sk.slice(4), expiresAt: Number(r.expiresAt) })),
  });
}

// At most `quota` outstanding (count-then-put; the race is accepted) and 10 creations a day.
async function invitesCreate(_: unknown, __: unknown, c: Ctx) {
  const db = await deps.store();
  if ((await db.query(`ACC#${c.acc}`, "INV#")).length >= quotaOf(c)) return err(409, "quota");
  if (!(await db.incr([window(`inv#${c.acc}`, 86_400, 10)]))) return err(429, "rate_limited");
  const token = newId();
  const id = inviteId(token);
  const expiresAt = nowSec() + INVITE_TTL;
  await db.tx([
    { put: { pk: `INV#${id}`, sk: "-", by: c.acc, expiresAt }, create: true },
    { put: { ...accKey(c.acc, `INV#${id}`), expiresAt } },
  ]);
  return ok({ token }); // shown once; only its SHA-256 is stored (I24)
}

async function invitesRevoke(i: In<typeof S.RevokeReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await db.get(accKey(c.acc, `INV#${i.id}`)))) return err(404, "not_found");
  await db.tx([{ del: accKey(c.acc, `INV#${i.id}`) }, { del: { pk: `INV#${i.id}`, sk: "-" } }]);
  return ok();
}

async function devicesRemove(i: In<typeof S.DeviceRemoveReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  const d = i.dev === c.dev ? undefined : await db.get(accKey(c.acc, `DEV#${i.dev}`));
  if (!d) return err(404, "not_found");
  const gen = c.gen + 1;
  await db.tx([
    { del: accKey(c.acc, `DEV#${i.dev}`) },
    { del: { pk: `CRED#${d.credId}`, sk: "-" } },
    { set: accKey(c.acc, "PROFILE"), values: { gen } },
  ]);
  await sweepDevice(db, i.dev);
  await devicesChanged(db, c.acc);
  return ok(await issueSession(c.acc, c.dev, gen)); // the removed device's token dies with the old generation
}

// Keys, devices, passkeys, the email index, outstanding invites and the history bundles go now. A tombstone without personal data
// stays for the invite tree; the handle stays reserved for 30 days.
async function deleteAccount(i: In<typeof S.StepUpReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  const p = c.profile;
  const devs = await db.query(`ACC#${c.acc}`, "DEV#");
  const done = await db.tx([
    {
      put: { ...accKey(c.acc, "PROFILE"), status: "deleted", gen: c.gen + 1, invitedBy: p.invitedBy ?? null, createdAt: p.createdAt, deletedAt: nowSec() },
    },
    { del: { pk: "DIR", sk: `A#${c.acc}` } },
    { del: { pk: `EM#${p.emailH}`, sk: "-" } },
    { put: { pk: `H#${p.handle}`, sk: "-", acc: "", expiresAt: nowSec() + 30 * 86_400 } },
    ...devs.flatMap((d): TxOp[] => [{ del: { pk: d.pk, sk: d.sk } }, { del: { pk: `CRED#${d.credId}`, sk: "-" } }]),
  ]);
  if (!done) return err(409, "conflict");
  // A link that completed between the device query and the tx left a device: it goes too.
  for (const d of await db.query(`ACC#${c.acc}`, "DEV#")) await db.tx([{ del: { pk: d.pk, sk: d.sk } }, { del: { pk: `CRED#${d.credId}`, sk: "-" } }]);
  for (const d of devs) await sweepDevice(db, String(d.dev));
  await sweepAccount(db, c.acc);
  await sweepArchive(db, c.acc);
  for (const inv of await db.query(`ACC#${c.acc}`, "INV#"))
    await db.tx([{ del: { pk: inv.pk, sk: inv.sk } }, { del: { pk: `INV#${inv.sk.slice(4)}`, sk: "-" } }]);
  return ok();
}

// This device's push endpoint (host-allowlisted by the schema) lives on its device row and goes with it.
async function pushSubscribe(i: In<typeof C.PushSubReq>, _: unknown, c: Ctx) {
  await (await deps.store()).set(accKey(c.acc, `DEV#${c.dev}`), { push: i.endpoint, pkey: i.p256dh ?? null, pauth: i.auth ?? null });
  return ok();
}

async function pushUnsubscribe(_: unknown, __: unknown, c: Ctx) {
  await (await deps.store()).set(accKey(c.acc, `DEV#${c.dev}`), { push: null, pkey: null, pauth: null });
  return ok();
}

// ---- second device by 4 words (I37): the old device reads the offer and approves it ----
const linkKey = (lookup: number) => ({ pk: `LINK#${lookup}`, sk: "-" });
/** 10 link reads or approvals per account per hour; an open link only, and only while the account has one device. */
async function openLink(c: Ctx, lookup: number) {
  const db = await deps.store();
  if (!(await db.incr([window(`lnk#${c.acc}`, 3600, 10)]))) return { db, res: err(429, "rate_limited") };
  const l = await db.get(linkKey(lookup));
  if (!l || l.approved !== false) return { db, res: err(404, "not_found") };
  if ((await db.query(`ACC#${c.acc}`, "DEV#")).length >= 2) return { db, res: err(409, "too_many") };
  return { db, l };
}

async function linkGet(i: In<typeof S.LinkReq>, _: unknown, c: Ctx) {
  const { l, res } = await openLink(c, i.lookup);
  if (!l) return res;
  return ok({ dev: String(l.dev), epk: String(l.epk), devicePk: String(l.devicePk), mlsPk: String(l.mlsPk), msgA: String(l.msgA) });
}

// Passkey step-up, once per link. The certificate is inside the box (opaque here); `complete` checks it.
async function linkApprove(i: In<typeof S.LinkApproveReq>, _: unknown, c: Ctx) {
  const { db, l, res } = await openLink(c, i.lookup);
  if (!l) return res;
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  const done = await db.tx([
    // gen: a recovery (or device removal) after this approval voids it (poll and complete compare it).
    { set: linkKey(i.lookup), values: { approved: true, acc: c.acc, gen: c.gen, msgB: i.msgB, sealed: i.sealed }, when: { approved: false } },
  ]);
  return done ? ok() : err(404, "not_found");
}

export const routes = {
  "link/get": linkGet,
  "link/approve": linkApprove,
  "push/subscribe": pushSubscribe,
  "push/unsubscribe": pushUnsubscribe,
  me,
  name: setName,
  "stepup/begin": stepupBegin,
  "invites/list": invitesList,
  "invites/create": invitesCreate,
  "invites/revoke": invitesRevoke,
  "devices/remove": devicesRemove,
  delete: deleteAccount,
  ...chatRoutes,
  ...arcRoutes,
  ...fileRoutes,
  ...callRoutes,
};
export const handler = router("account", routes);
