// admin Lambda: look up an account by handle, disable it or its whole invite chain, set its invite
// quota. The admin flag is read from the database on every request (wrap, auth "admin"); every change needs a fresh
// passkey assertion (step-up). The admin's own account is never disabled through here.
import type { z } from "zod";
import type * as S from "../../shared/auth.ts";
import { deps } from "../lib/deps.ts";
import { devicesChanged, dirRow } from "../lib/chat.ts";
import { closeDevice } from "../lib/notify.ts";
import { err, ok, router, type Ctx } from "../lib/handler.ts";
import { stepUpOk } from "../lib/kc.ts";
import { nowSec } from "../lib/store.ts";
import { dropBackup, getBackup, getSettings, putBackup, putSettings } from "../lib/settings.ts";
import type { Store } from "../lib/store.ts";

type In<T extends z.ZodType> = z.infer<T>;
const profileKey = (acc: string) => ({ pk: `ACC#${acc}`, sk: "PROFILE" });
const CHAIN_MAX = 1000;

async function lookup(i: In<typeof S.LookupReq>) {
  const db = await deps.store();
  const acc = (await db.get({ pk: `H#${i.handle}`, sk: "-" }))?.acc;
  const p = typeof acc === "string" && acc ? await db.get(profileKey(acc)) : undefined;
  if (!p) return err(404, "not_found");
  const children = await db.query(`ACC#${acc}`, "CHILD#");
  return ok({ acc, status: p.status, children: children.length });
}

// Every account in the directory, for the admin page. No email: only its HMAC is stored (I24).
async function list() {
  const db = await deps.store();
  const rows = await Promise.all(
    (await db.query("DIR", "A#", 500)).map(async (r) => ({ handle: String(r.handle), acc: String(r.acc), p: await db.get(profileKey(String(r.acc))), devices: (await db.query(`ACC#${String(r.acc)}`, "DEV#")).length })),
  );
  const handles = new Map(rows.map((r) => [r.acc, r.handle]));
  return ok({
    people: rows.flatMap(({ acc, handle, p, devices }) =>
      p && (p.status === "active" || p.status === "disabled")
        ? [{ acc, handle, status: p.status, isAdmin: p.isAdmin === true, quota: Number(p.quota ?? 5), devices, createdAt: Number(p.createdAt ?? 0), invitedBy: handles.get(String(p.invitedBy)) ?? null }]
        : [],
    ),
  });
}

/** Disables one account: status and a generation bump, so its live tokens die at once, and its invites. False if not active.
 *  Throws when it can't: an admin must never read "disabled" for an account that still works. */
export async function disable(db: Store, acc: string): Promise<boolean> {
  for (let n = 0; ; n++) {
    const p = await db.get(profileKey(acc));
    if (!p || p.status !== "active") return false;
    // Same tx: out of the people list, still in the admin's table (I54).
    const done = await db.tx([
      { set: profileKey(acc), values: { status: "disabled", gen: Number(p.gen) + 1 }, when: { status: "active", gen: p.gen } },
      { put: { ...dirRow(String(p.handle), acc), off: true } },
    ]);
    if (done) break;
    if (n === 3) throw new Error("disable_failed");
  }
  for (const d of await db.query(`ACC#${acc}`, "DEV#")) await closeDevice(db, String(d.dev)); // I31
  await devicesChanged(db, acc); // its groups rekey without it
  // Its outstanding invites go too (signup also refuses an inactive inviter's invite).
  for (const inv of await db.query(`ACC#${acc}`, "INV#"))
    await db.tx([{ del: { pk: inv.pk, sk: inv.sk } }, { del: { pk: `INV#${inv.sk.slice(4)}`, sk: "-" } }]);
  return true;
}

async function disableOne(i: In<typeof S.AdminAccReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  if (i.acc === c.acc) return err(400, "bad_input");
  if (!(await db.get(profileKey(i.acc)))) return err(404, "not_found");
  try {
    await disable(db, i.acc);
  } catch {
    return err(409, "conflict");
  }
  return ok();
}

// Breadth-first down the invite tree (CHILD# rows survive deletion as tombstones, so the chain stays whole).
async function disableChain(i: In<typeof S.AdminAccReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  if (!(await db.get(profileKey(i.acc)))) return err(404, "not_found");
  const seen = new Set([i.acc]);
  const queue = [i.acc];
  let disabled = 0;
  let failed = false;
  for (let n = 0; n < queue.length && n < CHAIN_MAX; n++) {
    const acc = queue[n]!;
    try {
      if (acc !== c.acc && (await disable(db, acc))) disabled++;
    } catch {
      failed = true; // the rest of the chain still goes; the admin is told to run it again
    }
    for (const ch of await db.query(`ACC#${acc}`, "CHILD#")) {
      const child = ch.sk.slice("CHILD#".length);
      if (seen.has(child)) continue;
      seen.add(child);
      queue.push(child);
    }
  }
  return failed ? err(409, "conflict") : ok({ disabled });
}

async function quota(i: In<typeof S.QuotaReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  return (await db.set(profileKey(i.acc), { quota: i.quota })) ? ok() : err(404, "not_found");
}

async function settings() {
  return ok({ ...(await getSettings(await deps.store())), relayReady: await deps.relayReady() });
}
async function settingsSet(i: In<typeof S.SettingsReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  await putSettings(db, { relay: i.relay });
  return ok();
}


// ---- backups (I59): the file holds the server's keys, so the switch and every download need a step-up ----
async function backup() {
  const b = await getBackup(await deps.store());
  return ok({ ready: deps.backup !== null, on: b !== null, last: b?.last ?? null });
}
async function backupSet(i: In<typeof S.BackupSetReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  if (!deps.backup) return err(404, "not_found");
  if (!i.on) await dropBackup(db);
  else if (!(await getBackup(db))) await putBackup(db, { code: deps.backup.newCode(), last: null });
  return ok();
}
async function backupMake(i: In<typeof S.BackupMakeReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await stepUpOk(db, c.acc, i.stepup))) return err(403, "stepup_required");
  const b = await getBackup(db);
  if (!deps.backup || !b) return err(404, "not_found");
  await putBackup(db, { ...b, last: nowSec() });
  return ok({ code: b.code, file: Buffer.from(await deps.backup.make(b.code)).toString("base64") });
}

export const routes = { list, lookup, settings, "settings/set": settingsSet, backup, "backup/set": backupSet, "backup/make": backupMake, disable: disableOne, "chain/disable": disableChain, quota };
export const handler = router("admin", routes);
