// Attachments and link previews on the main thread. Bytes are sealed and opened in the kcore worker; this file
// moves ciphertext (presigned PUT up, account Lambda ranges down), re-encodes photos, and makes in-memory blob: URLs.
// Nothing here is stored or cached (I18): blob: URLs live until the chat closes.
import type { z } from 'zod';
import { ApiError, post } from '../api/http.ts';
import { token } from '../api/session.ts';
import { fromB64, toB64 } from '../b64.ts';
import * as K from '../kcore/client.ts';
import type { FileArg, FileT, PrevArg } from '../kcore/protocol.ts';
import { BlobGetRes, BlobPutRes, MAX_FILE, UnfurlRes } from '../../../shared/files.ts';

const api = <S extends z.ZodType>(path: string, body: unknown, schema: S) => post(`/api/account/${path}`, body, schema, token());

/** Images bigger than this many pixels show as a download, not inline (decompression bombs, I42). */
const MAX_PX = 16_000_000;
/** Received images up to this size load when the chat opens; bigger files wait for a tap. */
export const AUTO_BYTES = 5 * 1024 * 1024;

/**
 * The type to render a file inline as, from its bytes only (never the sender's label, I42): a JPEG whose frame header
 * says ≤ 16 MP. Everything else downloads. Photos are always re-encoded to JPEG (PNG and WebP arrive as JPEG too);
 * GIFs download, since a GIF's frames can be bigger than the size its header states (a decompression bomb).
 */
export function inlineType(b: Uint8Array): 'image/jpeg' | null {
  const ok = (w: number, h: number) => w > 0 && h > 0 && w * h <= MAX_PX;
  if (b[0] !== 0xff || b[1] !== 0xd8) return null;
  // JPEG: walk the markers to the first frame header (SOF0..SOF15 except DHT, JPG and DAC).
  for (let i = 2; i + 9 < b.length; ) {
    if (b[i] !== 0xff) return null;
    const mk = b[i + 1]!;
    if (mk === 0xff) {
      i++;
      continue;
    }
    if (mk === 0x01 || (mk >= 0xd0 && mk <= 0xd8)) {
      i += 2;
      continue;
    }
    if (mk >= 0xc0 && mk <= 0xcf && mk !== 0xc4 && mk !== 0xc8 && mk !== 0xcc) return ok((b[i + 7]! << 8) | b[i + 8]!, (b[i + 5]! << 8) | b[i + 6]!) ? 'image/jpeg' : null;
    i += 2 + ((b[i + 2]! << 8) | b[i + 3]!);
  }
  return null;
}

/** A photo re-encoded on the device: JPEG, longest side ≤ max, which also drops EXIF and location. */
export async function toJpeg(blob: Blob, max: number, quality: number): Promise<{ bytes: Uint8Array; w: number; h: number } | null> {
  let bmp: ImageBitmap;
  try {
    bmp = await createImageBitmap(blob, { imageOrientation: 'from-image' });
  } catch {
    return null; // a type this browser can't decode (HEIC on most): sent as a file
  }
  const s = Math.min(1, max / Math.max(bmp.width, bmp.height));
  const w = Math.max(1, Math.round(bmp.width * s));
  const h = Math.max(1, Math.round(bmp.height * s));
  const cv = document.createElement('canvas');
  [cv.width, cv.height] = [w, h];
  const ctx = cv.getContext('2d');
  if (!ctx) return (bmp.close(), null);
  ctx.fillStyle = '#fff'; // transparent PNGs get a white background, not black
  ctx.fillRect(0, 0, w, h);
  ctx.drawImage(bmp, 0, 0, w, h);
  bmp.close();
  const out = await new Promise<Blob | null>((ok) => cv.toBlob(ok, 'image/jpeg', quality));
  return out ? { bytes: new Uint8Array(await out.arrayBuffer()), w, h } : null;
}

const PHOTO = /^image\/(jpeg|png|webp|heic|heif|avif|bmp)$/;
/** What a picked file becomes: photos re-encoded, anything else as it is. Throws 'too_big' over 25 MiB. */
export async function prepare(file: File): Promise<{ bytes: Uint8Array; n: string; m: string; w: number | null; h: number | null }> {
  if (PHOTO.test(file.type)) {
    const j = await toJpeg(file, 2048, 0.82);
    if (j && j.bytes.length <= MAX_FILE) return { bytes: j.bytes, n: `${file.name.replace(/\.[^.]{1,5}$/, '').slice(0, 190) || 'photo'}.jpg`, m: 'image/jpeg', w: j.w, h: j.h };
  }
  if (file.size > MAX_FILE) throw 'too_big';
  return { bytes: new Uint8Array(await file.arrayBuffer()), n: (file.name || 'file').slice(-200), m: file.type.slice(0, 80), w: null, h: null };
}

/**
 * Seals in the worker and uploads the ciphertext by presigned PUT (60 s, this exact size, never overwriting).
 * XHR, not fetch: only XHR reports upload progress. No cookies (withCredentials stays false); the page's
 * Referrer-Policy is no-referrer.
 */
export async function upload(chat: string, bytes: Uint8Array, onProgress?: (done: number) => void): Promise<{ ref: string; id: string }> {
  const { ref, ct } = await K.fileSeal(toB64(bytes));
  const body = fromB64(ct);
  const { fid, url } = await api('blob/put', { chat, size: body.length }, BlobPutRes);
  const status = await new Promise<number>((ok, fail) => {
    const x = new XMLHttpRequest();
    x.open('PUT', url);
    x.setRequestHeader('If-None-Match', '*');
    x.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
    x.onload = () => ok(x.status);
    x.onerror = x.ontimeout = () => fail(new ApiError(0, 'network'));
    x.send(body);
  });
  if (status < 200 || status >= 300) throw new ApiError(status, 'upload_failed');
  return { ref, id: fid };
}

/** Downloads a file of a message in parts through the account Lambda and opens it in the worker. */
export async function download(peer: string, mid: string, part: 'f' | 'i', f: FileT, onProgress?: (done: number) => void): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (let i = 0, n = 1; i < n; i++) {
    const r = await api('blob/get', { chat: peer, fid: f.id, part: i }, BlobGetRes);
    n = r.parts;
    parts.push(fromB64(r.ct));
    onProgress?.((i + 1) / n);
  }
  const ct = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  parts.reduce((o, p) => (ct.set(p, o), o + p.length), 0);
  return fromB64(await K.fileOpen(peer, mid, part, toB64(ct)));
}

// ---- blob: URLs, in memory for the open chat only (I42) ----
const urls = new Map<string, string>();
export const urlOf = (key: string) => urls.get(key);
/** An inline image URL for checked bytes. */
export function keepImage(key: string, bytes: Uint8Array, type: 'image/jpeg'): string {
  const u = URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer>], { type }));
  urls.set(key, u);
  return u;
}
/** Revokes every URL (the chat closed). */
export function forget(): void {
  for (const u of urls.values()) URL.revokeObjectURL(u);
  urls.clear();
}
/** Saves bytes as a download, always as application/octet-stream: a blob: URL is never navigated to or opened. */
export function save(bytes: Uint8Array | Blob, name: string): void {
  const u = URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer> | Blob], { type: 'application/octet-stream' }));
  const a = document.createElement('a');
  a.href = u;
  a.download = name;
  a.rel = 'noopener';
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 60_000);
}

/** Opens a preview's link after the user confirms its real host (punycode, as the browser will connect), I42. */
export function openLink(u: string, confirm: (host: string) => boolean): void {
  let x: URL;
  try {
    x = new URL(u);
  } catch {
    return;
  }
  if ((x.protocol === 'https:' || x.protocol === 'http:') && confirm(x.hostname)) window.open(x.href, '_blank', 'noopener,noreferrer');
}

// ---- link previews ----
/** The first http(s) link in a text, without trailing punctuation. */
export function firstLink(text: string): string | null {
  const m = /\bhttps?:\/\/[^\s<>"]+/i.exec(text);
  return m ? m[0].replace(/[.,;:!?)\]'}]+$/, '') : null;
}
/**
 * What may be sent to the unfurl Lambda: the link without its #fragment (keys and tokens live there), never one of
 * this app's own links (invites). Null otherwise.
 */
export function unfurlable(link: string): string | null {
  try {
    const u = new URL(link);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.origin === location.origin) return null;
    u.hash = '';
    return u.href.length <= 1000 ? u.href : null;
  } catch {
    return null;
  }
}
/** A link with a query string may be a one-time link (a login or reset): previewed only after a tap. */
export const autoPreview = (url: string) => !new URL(url).search;

export type Preview = { u: string; t: string; d: string; s: string; img: { bytes: Uint8Array; w: number; h: number; url: string } | null };
/** Asks the unfurl Lambda; its image is re-encoded here to ≤ 512 px JPEG before it is ever shown or sent. */
export async function fetchPreview(url: string): Promise<Preview | null> {
  let r: z.infer<typeof UnfurlRes>;
  try {
    r = await api('unfurl', { url }, UnfurlRes);
  } catch {
    return null;
  }
  let img: Preview['img'] = null;
  if (r.img && r.mime) {
    const raw = fromB64(r.img.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
    const j = await toJpeg(new Blob([raw], { type: r.mime }), 512, 0.7);
    if (j) img = { ...j, url: keepImage(`p:${url}`, j.bytes, 'image/jpeg') };
  }
  return { u: r.u ?? url, t: r.t, d: r.d, s: r.s, img };
}

/** The preview for a send: its image uploaded as a sealed file. */
export async function previewArg(chat: string, p: Preview): Promise<PrevArg> {
  let img: FileArg | null = null;
  if (p.img) {
    const up = await upload(chat, p.img.bytes);
    img = { ...up, n: 'preview.jpg', m: 'image/jpeg', w: p.img.w, h: p.img.h };
  }
  return { u: p.u, t: p.t, d: p.d, s: p.s, img };
}
