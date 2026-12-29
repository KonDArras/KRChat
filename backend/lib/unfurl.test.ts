// I8: the unfurl SSRF guards and parsing, against a local server with injected DNS.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { clean, dims, guardedGet, parseHtml, publicIp, Refused, tiktokVideo, unfurl, type Opts } from "./unfurl.ts";
import { handler } from "../handlers/unfurl.ts";

/** A PNG signature and IHDR saying w×h, then filler. */
const png = (w: number, h: number) => {
  const b = Buffer.alloc(56, 1);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]).copy(b);
  b.writeUInt32BE(w, 16);
  b.writeUInt32BE(h, 20);
  return b;
};
const PNG = png(40, 30);
let server: Server;
let port = 0;
const routes: Record<string, (res: import("node:http").ServerResponse) => void> = {
  "/page": (r) => r.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(
    `<html><head><title>Plain</title><meta property="og:title" content="Evil &amp; co&#x202E;txt.exe"><meta content="A desc" name="description"><meta property="og:image" content="/img.png"></head></html>`,
  ),
  "/img.png": (r) => r.writeHead(200, { "content-type": "image/png" }).end(PNG),
  "/fake.png": (r) => r.writeHead(200, { "content-type": "image/png" }).end("<svg onload=alert(1)>"),
  "/fakeimg": (r) => r.writeHead(200, { "content-type": "text/html" }).end(`<meta property="og:title" content="T"><meta property="og:image" content="/fake.png">`),
  "/bigimg": (r) => r.writeHead(200, { "content-type": "text/html" }).end(`<meta property="og:title" content="T"><meta property="og:image" content="/big.png">`),
  "/big.png": (r) => r.writeHead(200, { "content-type": "image/png" }).end(Buffer.concat([PNG, Buffer.alloc(2 * 1024 * 1024)])),
  "/huge": (r) => {
    r.writeHead(200, { "content-type": "text/html" });
    r.write(`<meta property="og:title" content="Huge">`);
    r.end(Buffer.alloc(3 * 1024 * 1024, 32));
  },
  "/bombimg": (r) => r.writeHead(200, { "content-type": "text/html" }).end(`<meta property="og:title" content="T"><meta property="og:image" content="/bomb.png">`),
  "/bomb.png": (r) => r.writeHead(200, { "content-type": "image/png" }).end(png(30_000, 30_000)),
  "/json": (r) => r.writeHead(200, { "content-type": "application/json" }).end("{}"),
  "/to-private": (r) => r.writeHead(302, { location: "http://evil.test/" }).end(),
  "/to-loopback2": (r) => r.writeHead(302, { location: `http://127.0.0.2:${port}/page` }).end(),
  "/r0": (r) => r.writeHead(302, { location: "/r1" }).end(),
  "/r1": (r) => r.writeHead(301, { location: "/r2" }).end(),
  "/r2": (r) => r.writeHead(307, { location: "/r3" }).end(),
  "/r3": (r) => r.writeHead(308, { location: "/page" }).end(),
  "/r1ok": (r) => r.writeHead(302, { location: "/page" }).end(),
  "/slow": () => {}, // never answers
};

beforeAll(async () => {
  server = createServer((req, res) => (routes[req.url ?? ""] ?? ((r) => r.writeHead(404).end()))(res));
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => server.close());

const DNS: Record<string, string[]> = { "good.test": ["127.0.0.1"], "evil.test": ["10.0.0.1"], "mixed.test": ["8.8.8.8", "10.0.0.1"] };
/** The local server stands in for the public internet: only 127.0.0.1 counts as public here. */
const o = (extra: Partial<Opts> = {}): Opts => ({
  resolve: (h, cb) => (DNS[h] ? cb(null, DNS[h]!.map((address) => ({ address, family: 4 }))) : cb(new Error(`ENOTFOUND ${h}`), [])),
  allow: (ip) => ip === "127.0.0.1",
  anyPort: true,
  ...extra,
});
const url = (p: string, host = "good.test") => `http://${host}:${port}${p}`;
const refused = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof Refused ? e.code : `other:${String(e)}`;
  }
  return "ok";
};

describe("SSRF guards (I8)", () => {
  it("publicIp refuses every non-public range", () => {
    for (const ip of [
      "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
      "255.255.255.255", "198.18.0.1", "192.0.2.1", "::1", "::", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::a00:1", "fc00::1",
      "fe80::1", "ff02::1", "2001:db8::1", "2001:0:4136:e378::1", "2002:a00:1::1", "not-an-ip", "",
    ])
      expect([ip, publicIp(ip)]).toEqual([ip, false]);
    for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450:4001::200e"]) expect([ip, publicIp(ip)]).toEqual([ip, true]);
  });

  it("refuses private IP literals in every spelling (the URL parser normalises them first)", async () => {
    for (const u of ["http://127.0.0.1/", "http://127.1/", "http://2130706433/", "http://0x7f.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[64:ff9b::a00:1]/", "http://169.254.169.254/latest/meta-data/", "http://100.64.0.1/"])
      expect([u, await refused(unfurl(u))]).toEqual([u, "blocked"]);
  });

  it("refuses a public name that resolves to a private address, or to a mix", async () => {
    expect(await refused(unfurl(url("/page", "evil.test"), o()))).toBe("blocked");
    expect(await refused(unfurl(url("/page", "mixed.test"), o()))).toBe("blocked");
  });

  it("checks every redirect hop, and stops after 3", async () => {
    expect(await refused(unfurl(url("/to-private"), o()))).toBe("blocked");
    expect(await refused(unfurl(url("/to-loopback2"), o()))).toBe("blocked");
    expect(await refused(unfurl(url("/r0"), o()))).toBe("redirects");
    expect((await unfurl(url("/r1ok"), o()))?.t).toBe("Evil & co txt.exe");
  });

  it("refuses non-HTTP schemes, userinfo and other ports", async () => {
    for (const u of ["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/", "data:text/html,hi"]) expect(await refused(unfurl(u))).toBe("scheme");
    expect(await refused(unfurl("http://user:pw@example.com/"))).toBe("userinfo");
    expect(await refused(unfurl("http://example.com:8080/"))).toBe("port");
    expect(await refused(unfurl("https://example.com:9001/"))).toBe("port");
  });

  it("times out a slow server", async () => {
    const t0 = Date.now();
    expect(await refused(unfurl(url("/slow"), o({ deadline: Date.now() + 300 })))).toBe("timeout");
    expect(Date.now() - t0).toBeLessThan(5000); // bounded: ~1 s here; unbounded backtracking takes hours
  });

  it("reads at most 2 MiB of HTML, and drops an image over 2 MiB", async () => {
    const r = await guardedGet(url("/huge"), "text/html", 2 * 1024 * 1024, o());
    expect([r.body.length, r.cut]).toEqual([2 * 1024 * 1024, true]);
    expect((await unfurl(url("/huge"), o()))?.t).toBe("Huge");
    const big = await unfurl(url("/bigimg"), o());
    expect([big?.t, big?.img]).toEqual(["T", undefined]);
  });

  it("accepts only HTML pages, and images whose bytes are really an image", async () => {
    expect(await refused(unfurl(url("/json"), o()))).toBe("type");
    const fake = await unfurl(url("/fakeimg"), o());
    expect([fake?.t, fake?.img]).toEqual(["T", undefined]);
    const p = await unfurl(url("/page"), o());
    expect(p).toEqual({ t: "Evil & co txt.exe", d: "A desc", s: "good.test", img: PNG.toString("base64"), mime: "image/png" });
  });

  it("drops an image whose header says over 16 MP, or a GIF (the sender's device decodes it)", async () => {
    const bomb = await unfurl(url("/bombimg"), o());
    expect([bomb?.t, bomb?.img]).toEqual(["T", undefined]);
    expect(dims(png(4000, 3000), "image/png")).toEqual([4000, 3000]);
    expect(dims(Buffer.from("GIF89a\x01\x00\x01\x00", "latin1"), "image/gif")).toBeUndefined();
    const vp8x = Buffer.alloc(30);
    vp8x.write("RIFF", 0, "latin1");
    vp8x.write("WEBPVP8X", 8, "latin1");
    vp8x.writeUIntLE(4999, 24, 3);
    vp8x.writeUIntLE(3999, 27, 3);
    expect(dims(vp8x, "image/webp")).toEqual([5000, 4000]);
    const jpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xc0, 0, 11, 8, 0x0b, 0xb8, 0x0f, 0xa0, 1, 1, 0x11, 0]);
    expect(dims(jpg, "image/jpeg")).toEqual([4000, 3000]);
  });
});

describe("parsing", () => {
  it("strips bidi, control and zero-width characters and caps lengths", () => {
    expect(clean("a‮b​c\u0000d\u2028e\ttab", 100)).toBe("a b c d e tab");
    expect(clean("x".repeat(300), 200)).toHaveLength(200);
    expect(clean("😀".repeat(150), 201)).not.toMatch(/[\ud800-\udbff]$/);
    expect(clean("&#x110000;&lt;b&gt;&#65;", 50)).toBe("<b>A");
  });

  it("reads og, twitter and name tags in either attribute order, first one wins", () => {
    expect(parseHtml(`<meta content='C' property='og:title'><meta property="og:title" content="D"><title>T</title><meta name=twitter:image content=/i.png>`)).toEqual({
      t: "C",
      d: undefined,
      s: undefined,
      image: "/i.png",
    });
  });

  it("parses a hostile 2 MiB page in linear time (no regex backtracking)", () => {
    const t0 = Date.now();
    expect(parseHtml("<title".repeat(350_000)).t).toBeUndefined();
    expect(parseHtml("<meta ".repeat(350_000)).t).toBeUndefined();
    const t1 = Date.now();
    expect(parseHtml(`<meta ${"a".repeat(1990)}>`.repeat(1000)).t).toBeUndefined(); // was 2.3 s: one home server thread serves everyone
    expect(Date.now() - t1).toBeLessThan(500);
    expect(Date.now() - t0).toBeLessThan(5000); // bounded: ~1 s here; unbounded backtracking takes hours
  });
});

describe("the unfurl Lambda handler (I7)", () => {
  it("never throws and never logs the URL or host", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(process.stdout, "write").mockImplementation((s) => (lines.push(String(s)), true));
    expect(await handler({ url: "http://127.0.0.1/secret-path" })).toEqual({});
    expect(await handler({ url: "not a url" })).toEqual({});
    expect(await handler(null)).toEqual({});
    spy.mockRestore();
    expect(lines).toHaveLength(3);
    expect(lines.join("")).not.toMatch(/127\.0\.0\.1|secret|not a url/);
    expect(JSON.parse(lines[0]!)).toMatchObject({ route: "unfurl", status: 404, code: "blocked" });
  });
});

describe("TikTok share links", () => {
  it("only a video on TikTok's own hosts gives an address, without tracking parameters", () => {
    const f = (u: string) => tiktokVideo(new URL(u));
    expect(f("https://m.tiktok.com/@some.one/video/7234567890123456789?_t=me&_r=1")).toBe("https://www.tiktok.com/@some.one/video/7234567890123456789");
    for (const u of ["https://vm.tiktok.com/ZM1/", "https://evil.example/@a/video/7234567890123456789", "https://www.tiktok.com/@a/video/12x", "https://www.tiktok.com/login"]) expect(f(u), u).toBeUndefined();
  });
});
