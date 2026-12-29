// The unfurl Lambda's fetcher (I8). It sees a URL in memory only: never stored, never logged.
// SSRF guards: http/https on the default port only, no userinfo; every address a name resolves to (and every IP literal)
// must be public, checked before connecting and on each of at most 3 redirects; the socket connects to the address that
// was checked (no DNS rebinding). 5 s per fetch, 8 s in all, no cookies, identity encoding, HTML and images ≤ 2 MiB.
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import http, { type IncomingMessage } from "node:http";
import https from "node:https";
import { BlockList, isIP } from "node:net";
import { MAX_IMG } from "../../shared/files.ts";

export class Refused extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

// IPv4: everything that isn't the public internet (RFC 6890 special-purpose ranges).
const v4 = new BlockList();
for (const [a, p] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const)
  v4.addSubnet(a, p, "ipv4");
// IPv6: only global unicast (2000::/3), which leaves out loopback, mapped and NAT64 IPv4, ULA, link-local and
// multicast; minus Teredo and 6to4 (they embed IPv4 addresses) and the documentation range.
const global6 = new BlockList();
global6.addSubnet("2000::", 3, "ipv6");
const bad6 = new BlockList();
bad6.addSubnet("2001::", 32, "ipv6");
bad6.addSubnet("2001:db8::", 32, "ipv6");
bad6.addSubnet("2002::", 16, "ipv6");

/** Whether an address is on the public internet. Anything that doesn't parse is not. */
export function publicIp(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) return !v4.check(ip, "ipv4");
  if (fam === 6) return global6.check(ip, "ipv6") && !bad6.check(ip, "ipv6");
  return false;
}

type Resolve = (host: string, cb: (e: Error | null, addrs: LookupAddress[]) => void) => void;
/** Test seams: the resolver, the address check and the port rule. Production uses the defaults. */
export type Opts = { resolve?: Resolve; allow?: (ip: string) => boolean; anyPort?: boolean; deadline?: number };
const sysResolve: Resolve = (host, cb) => dnsLookup(host, { all: true, verbatim: true }, cb);
const PER_FETCH_MS = 5000;
export const TOTAL_MS = 8000;
const MAX_HTML = 2 * 1024 * 1024;
const MAX_REDIRECTS = 3;

function checkUrl(u: URL, o: Opts) {
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Refused("scheme");
  if (u.username || u.password) throw new Refused("userinfo");
  if (u.port && !o.anyPort) throw new Refused("port");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) && !(o.allow ?? publicIp)(host)) throw new Refused("blocked");
}

/** dns.lookup's shape for http.request: resolves, refuses if any answer isn't public, then hands back checked addresses. */
function guardedLookup(o: Opts) {
  const allow = o.allow ?? publicIp;
  return (host: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) =>
    (o.resolve ?? sysResolve)(host, (e, addrs) => {
      if (e) return cb(e);
      if (!addrs.length || addrs.some((a) => !allow(a.address))) return cb(new Refused("blocked"));
      if (opts.all) cb(null, addrs);
      else cb(null, addrs[0]!.address, addrs[0]!.family);
    });
}

type Got = { url: URL; type: string; body: Buffer; cut: boolean };

/** One GET with redirects (each hop checked again), reading at most `max` bytes. */
export async function guardedGet(start: string, accept: string, max: number, o: Opts = {}): Promise<Got> {
  const deadline = o.deadline ?? Date.now() + TOTAL_MS;
  let url = new URL(start);
  for (let hop = 0; ; hop++) {
    checkUrl(url, o);
    const left = Math.min(PER_FETCH_MS, deadline - Date.now());
    if (left <= 0) throw new Refused("timeout");
    const res = await new Promise<IncomingMessage>((ok, no) => {
      const req = (url.protocol === "https:" ? https : http).request(url, {
        method: "GET",
        agent: false, // no shared sockets, no cookie jar
        lookup: guardedLookup(o) as never,
        signal: AbortSignal.timeout(left),
        headers: { "user-agent": "Mozilla/5.0 (compatible; KaraChatPreview/1.0)", accept, "accept-encoding": "identity", "accept-language": "en" },
      });
      req.on("response", ok);
      req.on("error", (e) => no(e instanceof Refused ? e : new Refused(e.name === "AbortError" || e.name === "TimeoutError" ? "timeout" : "fetch")));
      req.end();
    });
    const status = res.statusCode ?? 0;
    if ([301, 302, 303, 307, 308].includes(status)) {
      res.destroy();
      const loc = res.headers.location;
      if (hop >= MAX_REDIRECTS || !loc) throw new Refused("redirects");
      url = new URL(loc, url);
      continue;
    }
    if (status !== 200) {
      res.destroy();
      throw new Refused("status");
    }
    const chunks: Buffer[] = [];
    let n = 0;
    let cut = false;
    try {
      for await (const c of res as AsyncIterable<Buffer>) {
        n += c.length;
        if (n > max) {
          chunks.push(c.subarray(0, c.length - (n - max)));
          cut = true;
          break;
        }
        chunks.push(c);
      }
    } catch {
      throw new Refused("timeout");
    } finally {
      res.destroy();
    }
    return { url, type: String(res.headers["content-type"] ?? "").toLowerCase(), body: Buffer.concat(chunks), cut };
  }
}

const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = (s: string) =>
  s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,6});/gi, (m, e: string) => {
    if (e[0] !== "#") return ENT[e.toLowerCase()] ?? m;
    const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
  });
/** Preview text: entities decoded, control, format (bidi, zero-width) and separator characters out, spaces folded, capped. */
export const clean = (s: string | undefined, max: number) =>
  decode(s ?? "")
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max)
    .replace(/[\ud800-\udbff]$/, "");

/** og:/twitter:/name meta tags and the title, from the first 2 MiB of HTML. No DOM parser: regexes over tags only. */
type Found = { t?: string; d?: string; s?: string; image?: string };
export function parseHtml(html: string): Found {
  const meta: Record<string, string> = {};
  for (const tag of html.match(/<meta\b[^>]{0,2000}>/gi) ?? []) {
    const a: Record<string, string> = {};
    for (const m of tag.matchAll(/(?<![a-zA-Z:_-])([a-zA-Z:_-]{1,40})\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) a[m[1]!.toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
    const k = (a.property ?? a.name ?? "").toLowerCase();
    if (k && a.content !== undefined && !(k in meta)) meta[k] = a.content;
  }
  const title = /<title\b[^<>]{0,200}>([^<]{0,2000})<\/title>/i.exec(html)?.[1];
  return {
    t: meta["og:title"] ?? meta["twitter:title"] ?? title,
    d: meta["og:description"] ?? meta["twitter:description"] ?? meta.description,
    s: meta["og:site_name"],
    image: meta["og:image"] ?? meta["og:image:url"] ?? meta["og:image:secure_url"] ?? meta["twitter:image"] ?? meta["twitter:image:src"],
  };
}

const MAGIC: [string, (b: Buffer) => boolean][] = [
  ["image/jpeg", (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff],
  ["image/png", (b) => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))],
  ["image/gif", (b) => b.subarray(0, 4).toString("latin1") === "GIF8"],
  ["image/webp", (b) => b.subarray(0, 4).toString("latin1") === "RIFF" && b.subarray(8, 12).toString("latin1") === "WEBP"],
];
/** The type the bytes really are (the server's Content-Type is not trusted), or undefined. */
export const sniff = (b: Buffer) => MAGIC.find(([, ok]) => ok(b))?.[0];

/** Images over this many pixels are dropped: the sender's device decodes the image to re-encode it (a bomb). */
const MAX_PX = 16_000_000;
/** Width and height from the header of a sniffed image, or undefined (GIFs too: their frames can outgrow the header). */
export function dims(b: Buffer, mime: string): [number, number] | undefined {
  if (mime === "image/png") return b.length >= 24 ? [b.readUInt32BE(16), b.readUInt32BE(20)] : undefined;
  if (mime === "image/webp" && b.length >= 30) {
    const kind = b.subarray(12, 16).toString("latin1");
    if (kind === "VP8X") return [1 + b.readUIntLE(24, 3), 1 + b.readUIntLE(27, 3)];
    if (kind === "VP8 ") return [b.readUInt16LE(26) & 0x3fff, b.readUInt16LE(28) & 0x3fff];
    if (kind === "VP8L" && b[20] === 0x2f) {
      const v = b.readUInt32LE(21);
      return [1 + (v & 0x3fff), 1 + ((v >>> 14) & 0x3fff)];
    }
    return undefined;
  }
  if (mime !== "image/jpeg") return undefined;
  // JPEG: walk the markers to the first frame header (SOF0..SOF15 except DHT, JPG and DAC).
  for (let i = 2; i + 9 < b.length; ) {
    if (b[i] !== 0xff) return undefined;
    const mk = b[i + 1]!;
    if (mk === 0xff) i++;
    else if (mk === 0x01 || (mk >= 0xd0 && mk <= 0xd8)) i += 2;
    else if (mk >= 0xc0 && mk <= 0xcf && mk !== 0xc4 && mk !== 0xc8 && mk !== 0xcc) return [b.readUInt16BE(i + 7), b.readUInt16BE(i + 5)];
    else i += 2 + b.readUInt16BE(i + 2);
  }
  return undefined;
}
const sizeOk = (b: Buffer, mime: string) => {
  const d = dims(b, mime);
  return !!d && d[0] > 0 && d[1] > 0 && d[0] * d[1] <= MAX_PX;
};

const YOUTUBE = new Set(["youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com", "youtu.be"]);

const TIKTOK = new Set(["tiktok.com", "www.tiktok.com", "m.tiktok.com", "vm.tiktok.com", "vt.tiktok.com"]);
/** A TikTok video's plain address, without the sharer's tracking parameters. */
export const tiktokVideo = (u: URL) => {
  const m = TIKTOK.has(u.hostname) ? /^\/(@[\w.-]{1,40})\/video\/(\d{8,25})\/?$/.exec(u.pathname) : null;
  return m ? `https://www.tiktok.com/${m[1]}/video/${m[2]}` : undefined;
};

export type Preview = { t: string; d: string; s: string; img?: string; mime?: string; u?: string };

/** The preview of a URL, or null. Throws Refused when a guard says no. */
export async function unfurl(raw: string, o: Opts = {}): Promise<Preview | null> {
  const deadline = o.deadline ?? Date.now() + TOTAL_MS;
  const oo = { ...o, deadline };
  const u = new URL(raw);
  checkUrl(u, oo);
  let found: Found;
  let video: string | undefined;
  if (YOUTUBE.has(u.hostname)) {
    // EU consent pages hide YouTube's tags from AWS addresses; its oEmbed endpoint answers directly.
    const r = await guardedGet(`https://www.youtube.com/oembed?format=json&url=${encodeURIComponent(u.href)}`, "application/json", 64 * 1024, oo);
    const j = JSON.parse(r.body.toString("utf8")) as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === "string" ? v : undefined);
    found = { t: str(j.title), d: str(j.author_name), s: "YouTube", image: str(j.thumbnail_url) };
  } else if (TIKTOK.has(u.hostname)) {
    // The app shares short links: follow them (guarded, like any page) to the video, then ask oEmbed as for YouTube.
    video = tiktokVideo(u) ?? tiktokVideo((await guardedGet(u.href, "text/html", MAX_HTML, oo)).url);
    if (!video) throw new Refused("type");
    const r = await guardedGet(`https://www.tiktok.com/oembed?url=${encodeURIComponent(video)}`, "application/json", 64 * 1024, oo);
    const j = JSON.parse(r.body.toString("utf8")) as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === "string" ? v : undefined);
    found = { t: str(j.title) || str(j.author_name) || "TikTok", d: str(j.author_name), s: "TikTok", image: str(j.thumbnail_url) };
  } else {
    const r = await guardedGet(u.href, "text/html,application/xhtml+xml", MAX_HTML, oo);
    if (!/^(text\/html|application\/xhtml\+xml)/.test(r.type)) throw new Refused("type");
    found = parseHtml(r.body.toString("utf8"));
    found.s ??= r.url.hostname;
  }
  const out: Preview = { t: clean(found.t, 200), d: clean(found.d, 300), s: clean(found.s, 60), ...(video ? { u: video } : {}) };
  if (found.image) {
    try {
      const img = await guardedGet(new URL(decode(found.image), u).href, "image/jpeg,image/png,image/webp", MAX_IMG, oo);
      const mime = sniff(img.body);
      if (mime && !img.cut && sizeOk(img.body, mime)) Object.assign(out, { img: img.body.toString("base64"), mime });
    } catch {
      // the text preview still goes out
    }
  }
  return out.t || out.img ? out : null;
}
