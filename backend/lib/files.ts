// Attachments and link previews (I12, I8). Files go up to S3 by a presigned PUT and come down through blob/get;
// the server makes the key
// from the session's account and a chat the caller is in, and never sees a file's name, type or key (I1).
import type { z } from "zod";
import type * as F from "../../shared/files.ts";
import { PART, UnfurlRes } from "../../shared/files.ts";
import { dayOf } from "./arc.ts";
import { dmKey, roomKey } from "./chat.ts";
import { deps } from "./deps.ts";
import { err, ok, window, type Ctx } from "./handler.ts";
import { newId } from "./kc.ts";
import type { Store } from "./store.ts";

type In<T extends z.ZodType> = z.infer<T>;
const DAY = 86_400;
const KIB = 1024;
/** Days a file is served for: the `f/` lifecycle rule expires objects after 29 days (infra/data.tf), so ≤ 30 (I4). */
export const FILE_DAYS = 29;
/** Per account per day, and for everyone per day. */
export const LIMITS = { puts: 40, putKib: 100 * KIB, gets: 600, getKib: 300 * KIB, allPutKib: 1024 * KIB, allGetKib: 3 * 1024 * KIB };
export { PART };
export const UNFURL = { hour: 30, day: 100, all: 1000 };

/**
 * The S3 scope of a chat the caller is in, or undefined (404): a room the caller is a member of (`ROOM.accs`, the truth
 * for groups, I33), or a peer with a live 1:1 (`DM#`). Never the caller's own account.
 */
async function scopeOf(db: Store, c: Ctx, chat: string): Promise<string | undefined> {
  if (chat === c.acc) return undefined;
  const r = await db.get(roomKey(chat));
  if (r) return (r.accs as string[]).includes(c.acc) ? `r${chat}` : undefined;
  if (!(await db.get(dmKey(c.acc, chat)))) return undefined;
  return c.acc < chat ? `d${c.acc}_${chat}` : `d${chat}_${c.acc}`;
}

async function blobPut(i: In<typeof F.BlobPutReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  const scope = await scopeOf(db, c, i.chat);
  if (!scope) return err(404, "not_found");
  const kib = Math.ceil(i.size / KIB);
  const L = LIMITS;
  if (!(await db.incr([window(`fput#${c.acc}`, DAY, L.puts), window(`fputkb#${c.acc}`, DAY, L.putKib, kib), window("fputkb#all", DAY, L.allPutKib, kib)])))
    return err(429, "rate_limited");
  const fid = `${dayOf(0)}.${i.size}.${newId()}`;
  return ok({ fid, url: await deps.presign(`f/${scope}/${fid}`, i.size) });
}

/**
 * Downloads go through this route in PART-sized ranges: the bytes served are counted exactly, so a URL can't
 * be replayed past the daily caps, and S3 egress rides CloudFront's free tier. Base64url keeps a part under the 6 MB
 * Lambda response limit.
 */
async function blobGet(i: In<typeof F.BlobGetReq>, _: unknown, c: Ctx) {
  const [day = "", size = "0"] = i.fid.split(".");
  if (day < dayOf(FILE_DAYS) || day > dayOf(0)) return err(404, "not_found"); // read filter (I4)
  const total = Number(size);
  const parts = Math.ceil(total / PART);
  if (i.part >= parts) return err(400, "bad_input");
  const db = await deps.store();
  const scope = await scopeOf(db, c, i.chat);
  if (!scope) return err(404, "not_found");
  const start = i.part * PART;
  const len = Math.min(PART, total - start);
  const kib = Math.ceil(len / KIB);
  const L = LIMITS;
  if (!(await db.incr([window(`fget#${c.acc}`, DAY, L.gets), window(`fgetkb#${c.acc}`, DAY, L.getKib, kib), window("fgetkb#all", DAY, L.allGetKib, kib)])))
    return err(429, "rate_limited");
  const b = await deps.blobs.range(`f/${scope}/${i.fid}`, start, len);
  if (!b || b.length !== len) return err(404, "not_found");
  return ok({ ct: Buffer.from(b).toString("base64url"), parts });
}

/**
 * Link preview (I8): the session and limits are checked here, then the private unfurl Lambda fetches the page.
 * Its answer is parsed again (it is fetched content). The URL is never stored or logged.
 */
async function unfurl(i: In<typeof F.UnfurlReq>, _: unknown, c: Ctx) {
  const db = await deps.store();
  if (!(await db.incr([window(`unf#${c.acc}`, 3600, UNFURL.hour), window(`unfd#${c.acc}`, DAY, UNFURL.day), window("unf#all", DAY, UNFURL.all)])))
    return err(429, "rate_limited");
  let r: unknown;
  try {
    r = await deps.unfurl(i.url);
  } catch {
    return err(503, "busy"); // reserved concurrency 1: another preview is being fetched
  }
  const p = UnfurlRes.safeParse(r);
  return p.success && (p.data.t || p.data.img) ? ok(p.data) : err(404, "no_preview");
}

export const fileRoutes = { "blob/put": blobPut, "blob/get": blobGet, unfurl };
