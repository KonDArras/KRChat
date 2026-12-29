// Step 7 wire contract: history bundles (kcore ciphertext, base64url) and contact matching. A bundle names
// its chat (an account or room id the server already knows), a UTC day and the device that wrote it; nothing else.
import { z } from "zod";
import { Ark, B32, Handle, Id } from "./auth.ts";

const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();
const b64 = (min: number, max: number) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/);

/** A sealed bundle is at most 384 KiB (the worker trims the day to fit), so 524,288 base64url characters. */
export const MAX_BUNDLE = 384 * 1024;
export const BundleCt = b64(1, Math.ceil((MAX_BUNDLE * 4) / 3));
/** A UTC day as yyyymmdd; the server also checks it is a real, recent day. */
export const Day = z.string().length(8).regex(/^20\d{6}$/);
export const ARC_GET_MAX = 40;
export const ARC_LIST_MAX = 3000;
export const MATCH_MAX = 500;

const Ref = obj({ chat: Id, day: Day, dev: Id });
export const ArcPutReq = obj({ chat: Id, day: Day, ct: BundleCt });
export const ArcGetReq = obj({
  items: z
    .array(Ref)
    .min(1)
    .max(ARC_GET_MAX)
    .refine((rs) => new Set(rs.map((r) => `${r.chat}/${r.day}/${r.dev}`)).size === rs.length),
});
export const ArcKeyReq = obj({ ark: Ark });
export const ArcListRes = obj({ items: z.array(Ref).max(ARC_LIST_MAX) });
/** `rest`: refs not sent this time (the response is full); ask again for them. */
export const ArcGetRes = obj({ items: z.array(obj({ chat: Id, day: Day, dev: Id, ct: BundleCt })).max(ARC_GET_MAX), rest: z.array(Ref).max(ARC_GET_MAX) });
/** SHA-256 of trimmed, lowercased emails, hashed on the device. */
export const ContactsMatchReq = obj({ hashes: z.array(B32).min(1).max(MATCH_MAX).refine((a) => new Set(a).size === a.length) });
export const ContactsMatchRes = obj({ matches: z.array(obj({ acc: Id, handle: Handle })).max(MATCH_MAX) });

export const arcSchemas = { ArcPutReq, ArcGetReq, ArcKeyReq, ArcListRes, ArcGetRes, ContactsMatchReq, ContactsMatchRes };
