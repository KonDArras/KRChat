// The home server: the SQLite store must behave exactly like the in-memory one, uploads must have an S3 presigned
// PUT's limits (I12), retention must delete for good (I4), and the server must keep the headers and the socket rules.
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { issueSession } from "../../backend/lib/kc.ts";
import { deps } from "../../backend/lib/deps.ts";
import { MemoryStore, nowSec, type Store } from "../../backend/lib/store.ts";
import { makeBackup, newCode, restoreBackup } from "./backup.ts";
import { DiskBlobs } from "./blobs.ts";
import { Domain, loadConfig, loadSecrets, saveConfig } from "./config.ts";
import { adminInvite, start } from "./server.ts";
import { SqliteStore } from "./sqlite.ts";

const dir = mkdtempSync(join(tmpdir(), "kc-home-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe.each<[string, () => Store]>([
  ["memory", () => new MemoryStore()],
  ["sqlite", () => new SqliteStore(join(dir, `${Math.random()}.db`))],
])("store semantics: %s", (_, make) => {
  it("expired rows are absent everywhere and can be created again", async () => {
    const s = make();
    const k = { pk: "a", sk: "b" };
    await s.put({ ...k, expiresAt: nowSec() - 1 });
    expect(await s.get(k)).toBeUndefined();
    expect(await s.query("a", "")).toEqual([]);
    expect(await s.set(k, { x: 1 })).toBe(false);
    expect(await s.del(k)).toBeUndefined();
    await s.put({ ...k, expiresAt: nowSec() - 1 });
    expect(await s.put({ ...k, v: 1 }, true)).toBe(true);
    expect(await s.put({ ...k, v: 2 }, true)).toBe(false);
    expect(await s.del(k)).toMatchObject({ v: 1 });
    expect(await s.del(k)).toBeUndefined();
  });
  it("tx is all or nothing; when: null means absent, undefined throws", async () => {
    const s = make();
    await s.put({ pk: "p", sk: "1", g: 1 });
    expect(await s.tx([{ put: { pk: "p", sk: "2" } }, { set: { pk: "p", sk: "1" }, values: { g: 2 }, when: { g: 9 } }])).toBe(false);
    expect(await s.get({ pk: "p", sk: "2" })).toBeUndefined();
    expect(await s.tx([{ set: { pk: "p", sk: "1" }, values: { d: 1 }, when: { d: null, g: 1 } }])).toBe(true);
    expect(await s.tx([{ set: { pk: "p", sk: "1" }, values: { d: 2 }, when: { d: null } }])).toBe(false);
    expect(await s.tx([{ del: { pk: "p", sk: "no" }, mustExist: true }])).toBe(false);
    await expect(s.tx([{ set: { pk: "p", sk: "1" }, values: {}, when: { x: undefined } }])).rejects.toThrow();
  });
  it("del with `when` leaves a row that doesn't match (a resume can't burn a login challenge, I52)", async () => {
    const s = make();
    await s.put({ pk: "CH#x", sk: "-", kind: "auth" });
    expect(await s.del({ pk: "CH#x", sk: "-" }, { kind: "resume" })).toBeUndefined();
    expect(await s.get({ pk: "CH#x", sk: "-" })).toBeDefined();
    expect(await s.del({ pk: "CH#x", sk: "-" }, { kind: "auth" })).toMatchObject({ kind: "auth" });
    expect(await s.get({ pk: "CH#x", sk: "-" })).toBeUndefined();
  });
  it("query: exact prefix (no wildcards), key order, limit", async () => {
    const s = make();
    for (const sk of ["A_2", "A_1", "AB1", "A%1", "B"]) await s.put({ pk: "q", sk });
    expect((await s.query("q", "A_")).map((i) => i.sk)).toEqual(["A_1", "A_2"]);
    expect((await s.query("q", "A", 2)).map((i) => i.sk)).toEqual(["A%1", "AB1"]);
    expect(await s.query("q", "")).toHaveLength(5);
  });
  it("incr: all counters or none, up to the limit", async () => {
    const s = make();
    const c = (pk: string, limit: number, by = 1) => ({ pk, sk: "0", limit, ttl: 60, by });
    expect(await s.incr([c("x", 3, 2)])).toBe(true);
    expect(await s.incr([c("y", 9), c("x", 3, 2)])).toBe(false);
    expect(await s.get({ pk: "y", sk: "0" })).toBeUndefined();
    expect(await s.incr([c("x", 3)])).toBe(true);
    expect(await s.incr([c("x", 3)])).toBe(false);
  });
});

it("sqlite: a swept row is gone from the file, live rows survive a restart (I4)", async () => {
  const p = join(dir, "sweep.db");
  let s = new SqliteStore(p);
  await s.put({ pk: "old", sk: "-", ct: "EXPIREDCIPHERTEXT", expiresAt: nowSec() - 1 });
  await s.put({ pk: "live", sk: "-", v: 1 });
  s.sweep();
  s.close();
  expect(readFileSync(p).includes("EXPIREDCIPHERTEXT")).toBe(false);
  s = new SqliteStore(p);
  expect(await s.get({ pk: "live", sk: "-" })).toMatchObject({ v: 1 });
  s.close();
});

describe("blobs", () => {
  const b = new DiskBlobs(join(dir, "blobs"), "k");
  const up = (signed: string, body: string, h: Record<string, string> = {}, now?: number) =>
    b.upload(new URL(signed, "https://x"), { "content-length": String(body.length), "if-none-match": "*", ...h }, Readable.from([Buffer.from(body)]), now);
  it("takes a signed upload once; refuses another size, key, header, a late one and an overwrite (I12)", async () => {
    const u = b.sign("f/r1/20260101.5.a", 5);
    expect(await up(u, "hello!")).toBe(403);
    expect(await up(u, "hello", { "if-none-match": "" })).toBe(403);
    expect(await up(u.replace("size=5", "size=6"), "hello!")).toBe(403);
    expect(await up(u.replace("20260101.5.a", "20260101.5.b"), "hello")).toBe(403);
    expect(await up(u, "hello", {}, Date.now() + 61_000)).toBe(403);
    expect(await up(u, "hell", { "content-length": "5" })).toBe(403);
    expect(await up(u, "hello!!", { "content-length": "5" })).toBe(400);
    expect(await up(u, "hello")).toBe(200);
    expect(await up(u, "HELLO")).toBe(412);
    expect(Buffer.from((await b.get("f/r1/20260101.5.a"))!).toString()).toBe("hello");
    expect(readdirSync(join(dir, "blobs", "tmp"))).toEqual([]);
  });
  it("ranges, lists and deletes like S3", async () => {
    await b.put("arc/acc/c/20260101/d", Buffer.from("0123456789"));
    expect(Buffer.from((await b.range("arc/acc/c/20260101/d", 8, 5))!).toString()).toBe("89");
    expect(await b.range("arc/acc/c/20260101/d", 10, 5)).toBeUndefined();
    expect(await b.range("arc/none", 0, 5)).toBeUndefined();
    expect(await b.list("arc/acc/", 10)).toEqual(["arc/acc/c/20260101/d"]);
    expect(await b.list("arc/ac/", 10)).toEqual([]);
    await b.del(["arc/acc/c/20260101/d", "arc/acc/none"]);
    expect(await b.get("arc/acc/c/20260101/d")).toBeUndefined();
  });
  it("no key leaves the folder", async () => {
    for (const k of ["../x", "f/../../x", "f/./x", "/etc/passwd", "f//x", "f", "tmp/x", "f/a\\..\\b"]) await expect(b.get(k), k).rejects.toThrow("bad_key");
  });
  it("sweeps attachments after 29 days, history after 28 (I38, I43)", async () => {
    const age = async (k: string, days: number) => {
      await b.put(k, Buffer.from("x"));
      const t = Date.now() / 1000 - days * 86_400;
      utimesSync(join(dir, "blobs", k), t, t);
    };
    await age("f/s/new", 28.9);
    await age("f/s/old", 29.1);
    await age("arc/s/new", 27.9);
    await age("arc/s/old", 28.1);
    await age("arc/acc/chat/20260101/dev", 40);
    await b.sweep();
    expect(readdirSync(join(dir, "blobs", "arc")), "no folder names left behind").toEqual(["s"]);
    expect([await b.list("f/s/", 9), await b.list("arc/s/", 9)]).toEqual([["f/s/new"], ["arc/s/new"]]);
  });
});

describe("config", () => {
  it("secrets are made once, private to the owner, and a damaged file is never replaced", () => {
    const d = join(dir, "cfg");
    const a = loadSecrets(d);
    expect(loadSecrets(d)).toEqual(a);
    expect(statSync(join(d, "secrets.json")).mode & 0o777).toBe(0o600);
    writeFileSync(join(d, "secrets.json"), "{");
    expect(() => loadSecrets(d)).toThrow();
  });
  it("needs a real domain name, not an address; mail settings are checked", () => {
    for (const ok of ["chat.example.org", "a-b.duckdns.org"]) expect(Domain.safeParse(ok).success, ok).toBe(true);
    for (const no of ["192.168.1.4", "localhost", "https://a.org", "a.org/x", "a..org", "-a.org", "::1", ""]) expect(Domain.safeParse(no).success, no).toBe(false);
    const d = join(dir, "mail");
    const c = { smtpHost: "smtp.example.org", smtpPort: 587, smtpUser: "u", smtpPass: "p$'\" x", mailFrom: "a@example.org" };
    saveConfig(d, c);
    expect(loadConfig(d)).toEqual(c);
    expect(() => saveConfig(d, { ...c, mailFrom: "a@example.org\r\nBcc: x" })).toThrow();
  });
});

describe("server", () => {
  const domain = "chat.example.org";
  const before = { ...deps };
  let s: Awaited<ReturnType<typeof start>>;
  let base = "";
  let token = "";
  beforeAll(async () => {
    const site = join(dir, "site");
    mkdirSync(join(site, "assets"), { recursive: true });
    writeFileSync(join(site, "index.html"), "<!doctype html>");
    writeFileSync(join(site, "assets", "a.wasm"), "x");
    s = await start({ dir: join(dir, "data"), site, domain, sendEmail: async () => {} }, 0, "127.0.0.1");
    base = `127.0.0.1:${(s.server.address() as AddressInfo).port}`;
    await s.store.put({ pk: "ACC#a", sk: "PROFILE", handle: "ann", status: "active", gen: 1 });
    await s.store.put({ pk: "ACC#a", sk: "DEV#d", dev: "d" });
    token = (await issueSession("a", "d", 1)).token;
  });
  afterAll(async () => {
    await s.stop();
    Object.assign(deps, before);
  });
  const open = (origin: string, t: string) =>
    new Promise<WebSocket | number>((ok) => {
      const w = new WebSocket(`ws://${base}/ws`, ["kc", t], { origin });
      w.once("open", () => ok(w));
      w.once("unexpected-response", (_, r) => ok(r.statusCode!));
      w.once("error", () => {});
    });

  it("serves the app with the security headers and nothing outside it", async () => {
    const r = await fetch(`http://${base}/`);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-security-policy")).toContain(`connect-src 'self' wss://${domain};`);
    expect(r.headers.get("permissions-policy")).toBe("camera=(self), microphone=(self), geolocation=(), payment=(), usb=()");
    expect((await fetch(`http://${base}/assets/a.wasm`)).headers.get("content-type")).toBe("application/wasm");
    for (const p of ["/secrets.json", "/..%2fdata/secrets.json", "/karachat.db", "/blob/f/r/x"]) expect((await fetch(`http://${base}${p}`)).status, p).toBeGreaterThanOrEqual(404);
  });
  it("runs the real API: hello, 401 without a session, POST only, a body cap", async () => {
    const post = (p: string, body = "{}", h = {}) => fetch(`http://${base}/api/${p}`, { method: "POST", body, headers: h });
    expect(await (await post("hello", "")).json()).toMatchObject({ ok: true });
    expect((await post("account/me")).status).toBe(401);
    expect(await (await post("account/me", "{}", { "x-kc-session": token })).json()).toMatchObject({ handle: "ann" });
    expect((await fetch(`http://${base}/api/hello`)).status).toBe(405);
    expect((await post("auth/login/begin", "x".repeat(700_000))).status).toBe(413);
  });
  it("an admin invite works once made, and only its hash is stored (I24)", async () => {
    const link = await adminInvite(s.store, domain);
    const t = link.split("/invite/")[1]!;
    const r = await fetch(`http://${base}/api/auth/invite/check`, { method: "POST", body: JSON.stringify({ invite: t }) });
    expect(r.status).toBe(200);
    expect(readFileSync(join(dir, "data", "karachat.db-wal")).includes(t)).toBe(false);
  });
  it("socket: wrong origin 403, bad token 401, pings arrive, a client frame closes it (I31)", async () => {
    expect(await open("https://evil.example", token)).toBe(403);
    expect(await open(`https://${domain}`, "bad")).toBe(401);
    const w = (await open(`https://${domain}`, token)) as WebSocket;
    const got = new Promise((ok) => w.once("message", (d) => ok(String(d))));
    const row = await s.store.get({ pk: "DEV#d", sk: "CONN" });
    expect(await deps.wsPost(String(row!.conn), '{"t":"mail"}')).toBe(true);
    expect(await got).toBe('{"t":"mail"}');
    const closed = new Promise((ok) => w.once("close", ok));
    w.send("x");
    await closed;
    await expect.poll(() => s.store.get({ pk: "DEV#d", sk: "CONN" })).toBeUndefined();
    expect(await deps.wsPost(String(row!.conn), "x")).toBe(false);
  });
});

describe("backup (I59)", () => {
  const mail = { smtpHost: "smtp.example.org", smtpPort: 587, smtpUser: "u", smtpPass: "MAILPASSWORD", mailFrom: "a@example.org" };
  const soon = nowSec() + 1000;
  const from = join(dir, "bk-from");
  const code = newCode();
  let file: Uint8Array;
  beforeAll(async () => {
    loadSecrets(from);
    saveConfig(from, mail);
    const s = new SqliteStore(join(from, "karachat.db"));
    await s.put({ pk: "ACC#a", sk: "PROFILE", handle: "ann", gen: 3 });
    await s.put({ pk: "ROOM#r", sk: "-", accs: ["a", "b"], expiresAt: soon });
    await s.put({ pk: "ACC#a", sk: "ROOM#r", expiresAt: soon });
    await s.put({ pk: "ROOM#old", sk: "-", accs: ["a"], expiresAt: nowSec() - 1 });
    for (const [pk, sk] of [["DEV#d", "MSG#1"], ["GRP#g", "M#1"], ["DEV#d", "KP#1"], ["INV#x", "-"], ["DEV#d", "CONN"], ["GRP#g", "META"]] as const) await s.put({ pk, sk, ct: "x", expiresAt: soon });
    file = makeBackup(s, from, "chat.example.org", code);
    s.close();
  });

  it("a new server gets the accounts, groups, secrets, mail settings and domain, and no message or login", async () => {
    const to = join(dir, "bk-to");
    mkdirSync(to);
    expect(await restoreBackup(file, ` ${code.toLowerCase().replaceAll("-", " ")} `, to)).toBe("chat.example.org");
    expect(loadSecrets(to)).toEqual(loadSecrets(from));
    expect(loadConfig(to)).toEqual(mail);
    expect(statSync(join(to, "secrets.json")).mode & 0o777).toBe(0o600);
    expect(readdirSync(to).sort()).toEqual(["config.json", "karachat.db", "secrets.json"]);
    const s = new SqliteStore(join(to, "karachat.db"));
    expect(s.all().map((r) => `${r.pk} ${r.sk}`).sort()).toEqual(["ACC#a PROFILE", "ACC#a ROOM#r", "ROOM#r -"]);
    expect(Number((await s.get({ pk: "ROOM#r", sk: "-" }))!.expiresAt)).toBeGreaterThan(nowSec() + 29 * 86_400);
    s.close();
  });
  it("shows nothing without the code; a wrong code, a changed byte or another file restores nothing", async () => {
    for (const s of ["ann", "MAILPASSWORD", "chat.example.org"]) expect(Buffer.from(file).includes(s), s).toBe(false);
    const to = join(dir, "bk-bad");
    mkdirSync(to);
    const bent = Buffer.from(file);
    bent[60]! ^= 1;
    await expect(restoreBackup(file, newCode(), to)).rejects.toThrow();
    await expect(restoreBackup(bent, code, to)).rejects.toThrow();
    await expect(restoreBackup(Buffer.from("hello"), code, to)).rejects.toThrow("not_a_backup");
    expect(readdirSync(to)).toEqual([]);
  });
  it("never overwrites a server that has data", async () => {
    const before = readFileSync(join(from, "secrets.json"), "utf8");
    await expect(restoreBackup(file, code, from)).rejects.toThrow("has_data");
    expect(readFileSync(join(from, "secrets.json"), "utf8")).toBe(before);
  });
});

describe("installer files", () => {
  const read = (f: string) => readFileSync(join(import.meta.dirname, f), "utf8");
  it("the web server never logs a request: Caddy's two request loggers are off, and no access log (I7)", () => {
    const caddy = read("Caddyfile").replace(/^\s*#.*$/gm, "").trim();
    expect(caddy).toMatch(/^\{\s*log default \{\s*exclude http\.log\.error http\.handlers\.reverse_proxy\s*\}\s*\}/); // the global block comes first
    expect(caddy.match(/\blog\b(?!\.)/g)).toHaveLength(1);
  });
  it("the relay refuses private, local and embedded-IPv4 peers, and TCP relaying (I58)", () => {
    const run = read("turn/run.sh");
    for (const r of ["10.0.0.0-", "127.0.0.0-", "169.254.0.0-", "172.16.0.0-", "192.168.0.0-", "::-::1", "::ffff:0:0-", "64:ff9b::-", "2002::-", "fc00::-", "fe80::-"]) expect(run).toContain(` ${r}`);
    expect(run).toMatch(/^no-tcp-relay$/m);
  });
  it("the AWS template installs this repo's code and has no ready-made SSM policy (I11)", () => {
    const t = read("../aws/karachat.yaml");
    expect(t.match(/Default: "?https:.*/g)).toEqual(['Default: "https://github.com/KonDArras/KRChat.git"']);
    expect(t).not.toContain("AmazonSSMManagedInstanceCore");
  });
});

describe("call relay logins", () => {
  it("expire after an hour, never carry the secret, and pass the app's own ICE rules", async () => {
    const { turnServers } = await import("./turn.ts");
    const { IceServer } = await import("../../shared/calls.ts");
    const ice = turnServers("s3cret-s3cret", "chat.example.org", 1000).iceServers[0]!;
    expect(ice.username).toBe("4600:kc");
    expect(IceServer.parse(ice).urls).toHaveLength(2);
    expect(JSON.stringify(ice)).not.toContain("s3cret");
  });
});
