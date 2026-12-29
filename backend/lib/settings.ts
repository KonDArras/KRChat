// What the admin can switch from the Admin page. One row, no expiry; a missing row or field means the default.
import type { Store } from "./store.ts";

const KEY = { pk: "CFG", sk: "-" };
export async function getSettings(db: Store): Promise<{ relay: boolean }> {
  const r = await db.get(KEY);
  return { relay: r?.relay !== false };
}

/** Backups from the Admin page (I59): off until the admin turns them on. One code opens every file made while they are on. */
const BACKUP = { pk: "CFG", sk: "BACKUP" };
export async function getBackup(db: Store): Promise<{ code: string; last: number | null } | null> {
  const r = await db.get(BACKUP);
  return typeof r?.code === "string" ? { code: r.code, last: typeof r.last === "number" ? r.last : null } : null;
}
export const putBackup = (db: Store, b: { code: string; last: number | null }) => db.put({ ...BACKUP, ...b });
export const dropBackup = (db: Store) => db.del(BACKUP);
export const putSettings = (db: Store, s: { relay: boolean }) => db.put({ ...KEY, relay: s.relay });
