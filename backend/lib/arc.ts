// History bundles and archive epoch keys (I38). Bundles live in the blobs bucket under
// arc/<acc>/<chat>/<day>/<dev>; the account and device come from the session, never from the request (I5).
import type { z } from "zod";
import type * as A from "../../shared/arc.ts";
import { ARC_LIST_MAX, MAX_BUNDLE } from "../../shared/arc.ts";
import { MAX_ARKS } from "../../shared/auth.ts";
import { deps } from "./deps.ts";
import { err, ok, window, type Ctx } from "./handler.ts";
import { unb64 } from "./kc.ts";
import { nowSec, type Store } from "./store.ts";

type In<T extends z.ZodType> = z.infer<T>;
const DAY = 86_400;
/** Days a bundle is served for: the lifecycle rule expires `arc/` after 28 days (infra/data.tf). */
export const KEEP_DAYS = 28;
/** Bundle PUTs and KiB per account per day: 50 people at the cap stay near $0.50/month. */
export const PUTS_PER_DAY = 60;
export const KIB_PER_DAY = 8192;
/** Restore reads per account per day: a full 28-day restore takes about (chats × days) / 40 gets. */
export const LISTS_PER_DAY = 10;
export const GETS_PER_DAY = 40;
/** Epoch numbers stay small, so a client can't burn the u32 space (kcore skips sealed keys from 2^31). */
export const MAX_EPOCH = 2 ** 20;
/** Raw bytes one `arc/get` returns at most; the rest come back as `rest` (Lambda responses stop at 6 MB). */
export const GET_BYTES = 3 * 1024 * 1024;

/** yyyymmdd of the UTC day `back` days ago (server clock). */
export const dayOf = (back = 0) => new Date((nowSec() - back * DAY) * 1000).toISOString().slice(0, 10).replaceAll("-", "");
/** Read filter (I4): only days the lifecycle rule hasn't expired yet. */
const recent = (day: string) => day >= dayOf(KEEP_DAYS) && day <= dayOf(0);
const prefix = (acc: string) => `arc/${acc}/`;
const key = (acc: string, chat: string, day: string, dev: string) => `${prefix(acc)}${chat}/${day}/${dev}`;
const arkSk = (epoch: number) => `ARK#${String(epoch).padStart(10, "0")}`;

// Only today or yesterday (UTC): an object is written at most a day after the day it names, so the 28-day
// lifecycle (which S3 runs up to a day late) removes it by day + 30 (I4).
async function arcPut(i: In<typeof A.ArcPutReq>, _: unknown, c: Ctx) {
  if (i.day !== dayOf(0) && i.day !== dayOf(1)) return err(400, "bad_day");
  const body = unb64(i.ct);
  if (body.length > MAX_BUNDLE) return err(400, "bad_input");
  const db = await deps.store();
  const kib = Math.ceil(body.length / 1024);
  if (!(await db.incr([window(`arcput#${c.acc}`, DAY, PUTS_PER_DAY), window(`arckb#${c.acc}`, DAY, KIB_PER_DAY, kib)])))
    return err(429, "rate_limited");
  await deps.blobs.put(key(c.acc, i.chat, i.day, c.dev), body);
  return ok();
}

async function arcList(_: unknown, __: unknown, c: Ctx) {
  if (!(await (await deps.store()).incr([window(`arclist#${c.acc}`, DAY, LISTS_PER_DAY)]))) return err(429, "rate_limited");
  const p = prefix(c.acc);
  const items = [];
  for (const k of await deps.blobs.list(p, ARC_LIST_MAX)) {
    const [chat, day, dev] = k.slice(p.length).split("/");
    if (chat && day && dev && recent(day)) items.push({ chat, day, dev });
  }
  return ok({ items });
}

async function arcGet(i: In<typeof A.ArcGetReq>, _: unknown, c: Ctx) {
  if (!(await (await deps.store()).incr([window(`arcget#${c.acc}`, DAY, GETS_PER_DAY)]))) return err(429, "rate_limited");
  const items = [];
  const rest = [];
  let bytes = 0;
  for (const r of i.items) {
    if (!recent(r.day)) continue;
    if (bytes >= GET_BYTES) {
      rest.push(r);
      continue;
    }
    const b = await deps.blobs.get(key(c.acc, r.chat, r.day, r.dev));
    if (!b) continue;
    bytes += b.length;
    items.push({ ...r, ct: Buffer.from(b).toString("base64url") });
  }
  return ok({ items, rest });
}

/**
 * A rotated epoch key, sealed to the recovery key on the device. The newest MAX_ARKS are kept. The same
 * record again is fine (a retry); another record for a taken epoch is `epoch_taken`, and the device rotates again.
 */
async function arcKey(i: In<typeof A.ArcKeyReq>, _: unknown, c: Ctx) {
  const b = unb64(i.ark);
  const epoch = b.length > 4 ? b.readUInt32BE(0) : 0;
  if (epoch < 1 || epoch >= MAX_EPOCH) return err(400, "bad_input");
  const db = await deps.store();
  if (!(await db.incr([window(`ark#${c.acc}`, DAY, 10)]))) return err(429, "rate_limited");
  // Epochs go up one at a time, so nobody can jump ahead to evict real keys or exhaust the epoch space.
  const top = (await db.query(`ACC#${c.acc}`, "ARK#")).at(-1);
  if (epoch > (top ? Number(String(top.sk).slice(4)) : 0) + 1) return err(400, "bad_epoch");
  const row = { pk: `ACC#${c.acc}`, sk: arkSk(epoch) };
  if (!(await db.put({ ...row, ark: i.ark }, true))) return (await db.get(row))?.ark === i.ark ? ok() : err(409, "epoch_taken");
  const rows = await db.query(`ACC#${c.acc}`, "ARK#");
  for (const r of rows.slice(0, Math.max(0, rows.length - MAX_ARKS))) await db.del({ pk: r.pk, sk: r.sk });
  return ok();
}

/** The sealed epoch keys recovery hands out with the backup. */
export async function arksOf(db: Store, acc: string): Promise<string[]> {
  return (await db.query(`ACC#${acc}`, "ARK#")).slice(-MAX_ARKS).map((r) => String(r.ark));
}

/** Account deletion: every bundle and every sealed epoch key. */
export async function sweepArchive(db: Store, acc: string) {
  await deps.blobs.del(await deps.blobs.list(prefix(acc), Infinity));
  for (const r of await db.query(`ACC#${acc}`, "ARK#")) await db.del({ pk: r.pk, sk: r.sk });
}

export const arcRoutes = { "arc/put": arcPut, "arc/list": arcList, "arc/get": arcGet, "arc/key": arcKey };
