// What the admin can switch from the Admin page. One row, no expiry; a missing row or field means the default.
import type { Store } from "./store.ts";

const KEY = { pk: "CFG", sk: "-" };
export async function getSettings(db: Store): Promise<{ relay: boolean }> {
  const r = await db.get(KEY);
  return { relay: r?.relay !== false };
}
export const putSettings = (db: Store, s: { relay: boolean }) => db.put({ ...KEY, relay: s.relay });
