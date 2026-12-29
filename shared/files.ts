// Step 8 wire contract: attachments (kcore ciphertext up to S3 by presigned PUT, down through the account
// Lambda in parts) and link previews.
// The server learns a file's chat, day and ciphertext size, never its name, type or key (I1).
import { z } from "zod";
import { Id } from "./auth.ts";

const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();

/** 25 MiB of plaintext, sealed by kcore in 1 MiB chunks: version ‖ 19-byte prefix ‖ chunks with 16-byte tags. */
export const MAX_FILE = 25 * 1024 * 1024;
/** Padmé (as kcore's `file::padme`): the padded plaintext length, ≤ 12% more. n ≤ 2^31 (no 32-bit bit operations). */
export const padme = (n: number) => {
  if (n < 2) return n;
  const e = Math.floor(Math.log2(n));
  const step = 2 ** (e - (31 - Math.clz32(e)) - 1);
  return Math.ceil(n / step) * step;
};
/** The exact ciphertext size kcore makes for n plaintext bytes (`file::sealed_len`). */
export const sealedLen = (n: number) => {
  const p = padme(n);
  return 1 + 19 + p + Math.max(1, Math.ceil(p / (1024 * 1024))) * 16;
};
/** P2P files: up to 2 GiB, sealed in 1 MiB chunks; piece 0 carries the 20-byte header. */
export const MAX_P2P = 2 ** 31;
export const CHUNK = 1024 * 1024;
export const HEADER = 20;
export const p2pChunks = (s: number) => Math.max(1, Math.ceil(padme(s) / CHUNK));
/** The byte length of piece i of a file of s bytes. */
export const pieceLen = (s: number, i: number) => (i === 0 ? HEADER : 0) + Math.min(CHUNK, padme(s) - i * CHUNK) + 16;
/** The ciphertext size the server put in a fid (it signed the PUT for exactly that many bytes). */
export const fidSize = (fid: string) => Number(fid.split(".")[1]);
export const MAX_SEALED = sealedLen(MAX_FILE);
/** The server's id for a file: its UTC day, its ciphertext size and 16 random bytes (`yyyymmdd.size.rand`). */
export const Fid = z.string().max(48).regex(/^20\d{6}\.[1-9]\d{0,8}\.[A-Za-z0-9_-]{22}$/);
/** Downloads come through the account Lambda in parts of this many bytes (base64url stays under 6 MB). */
export const PART = 3 * 1024 * 1024;
/** A presigned S3 URL (a path on the same server when self-hosted, and in the e2e fake). */
export const BlobUrl = z.string().max(4096).regex(/^(https:\/\/[a-z0-9.-]+\/|\/__blob\/|\/blob\/)/);
/** Unfurl: a preview's text fields (cleaned by the unfurl Lambda) and its image, re-encoded later on the device. */
export const MAX_URL = 1000;
export const MAX_IMG = 2 * 1024 * 1024;
export const ImgMime = z.enum(["image/jpeg", "image/png", "image/gif", "image/webp"]);

export const BlobPutReq = obj({ chat: Id, size: z.number().int().min(sealedLen(0)).max(MAX_SEALED) });
export const BlobPutRes = obj({ fid: Fid, url: BlobUrl });
export const BlobGetReq = obj({ chat: Id, fid: Fid, part: z.number().int().min(0).max(Math.ceil(MAX_SEALED / PART) - 1) });
export const BlobGetRes = obj({ ct: z.string().max(Math.ceil((PART * 4) / 3)).regex(/^[A-Za-z0-9_-]+$/), parts: z.number().int().min(1).max(Math.ceil(MAX_SEALED / PART)) });
export const UnfurlReq = obj({ url: z.string().min(8).max(MAX_URL).regex(/^https?:\/\/[^\s]+$/i) });
export const UnfurlRes = obj({
  t: z.string().max(200),
  d: z.string().max(300),
  s: z.string().max(60),
  img: z.string().max(Math.ceil((MAX_IMG * 4) / 3) + 4).regex(/^[A-Za-z0-9+/]*={0,2}$/).optional(),
  mime: ImgMime.optional(),
  /** A TikTok share link's real address, so its player can open. */
  u: z.string().max(200).regex(/^https:\/\/www\.tiktok\.com\/@[\w.-]{1,40}\/video\/\d{8,25}$/).optional(),
});

export const fileSchemas = { BlobPutReq, BlobPutRes, BlobGetReq, BlobGetRes, UnfurlReq, UnfurlRes };
