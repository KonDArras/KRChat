// Step 8 (I12, I13, I43): attachment routes and the unfurl route of the account Lambda.
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { deps, MemoryBlobs } = await import("./deps.ts");
const { MemoryStore } = await import("./store.ts");
const { issueSession, newId, newB32 } = await import("./kc.ts");
const { dayOf } = await import("./arc.ts");
const { FILE_DAYS, LIMITS, UNFURL } = await import("./files.ts");
const { PART, MAX_SEALED, sealedLen } = await import("../../shared/files.ts");
const account = (await import("../handlers/account.ts")).handler;

let store: InstanceType<typeof MemoryStore>;
let blobs: InstanceType<typeof MemoryBlobs>;
let logs: string[];
let signed: { key: string; size: number }[];
let unfurled: string[];

beforeEach(() => {
  store = new MemoryStore();
  blobs = new MemoryBlobs();
  logs = [];
  signed = [];
  unfurled = [];
  deps.store = async () => store;
  deps.blobs = blobs;
  deps.param = async (n: string) => `test-${n}`;
  deps.presign = async (key, size) => (signed.push({ key, size }), `https://bucket.example/${key}?sig`);
  deps.unfurl = async (url) => (unfurled.push(url), { t: "A title", d: "", s: "example.com" });
  vi.spyOn(process.stdout, "write").mockImplementation((s) => (logs.push(String(s)), true));
});

type Res = { status: number; body: Record<string, unknown> };
async function acct(route: string, body: unknown, token?: string): Promise<Res> {
  const headers: Record<string, string> = { "x-origin-secret": "test-ORIGIN_SECRET_PARAM" };
  if (token) headers["x-kc-session"] = token;
  const r = (await account({ rawPath: `/api/account/${route}`, body: JSON.stringify(body), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2)) as {
    statusCode: number;
    body: string;
  };
  return { status: r.statusCode, body: JSON.parse(r.body) as Record<string, unknown> };
}

type User = { acc: string; token: string };
async function mkUser(): Promise<User> {
  const acc = newId();
  const dev = newId();
  await store.put({ pk: `ACC#${acc}`, sk: "PROFILE", handle: `u${acc.slice(0, 5)}`, status: "active", gen: 1, identityPk: newB32() });
  await store.put({ pk: `ACC#${acc}`, sk: `DEV#${dev}`, dev, devicePk: newB32(), mlsPk: newB32(), credId: newId() });
  return { acc, token: ((await issueSession(acc, dev, 1)) as { token: string }).token };
}
const dm = (a: User, b: User, expiresAt = Math.floor(Date.now() / 1000) + 86_400) =>
  store.put({ pk: a.acc < b.acc ? `DM#${a.acc}#${b.acc}` : `DM#${b.acc}#${a.acc}`, sk: "-", grp: newId(), expiresAt });
const room = async (...us: User[]) => {
  const r = newId();
  await store.put({ pk: `ROOM#${r}`, sk: "-", accs: us.map((u) => u.acc), admins: [us[0]!.acc] });
  return r;
};
const put = (u: User, chat: string, size = 100) => acct("blob/put", { chat, size }, u.token);
const get = (u: User, chat: string, fid: string, part = 0) => acct("blob/get", { chat, fid, part }, u.token);

describe("attachments (I12, I43)", () => {
  it("needs a session and a strict, capped body", async () => {
    const u = await mkUser();
    for (const r of ["blob/put", "blob/get", "unfurl"]) expect((await acct(r, {})).status).toBe(401);
    const chat = newId();
    for (const b of [
      { chat, size: 100, x: 1 },
      { chat, size: MAX_SEALED + 1 },
      { chat, size: sealedLen(0) - 1 },
      { chat: "short", size: 100 },
      { chat, fid: "20261218.100.../../arc/x", part: 0 },
      { chat, fid: `${dayOf(0)}.0100.${newId()}`, part: 0 },
      { chat, fid: `${dayOf(0)}.100.${newId()}`, part: -1 },
    ])
      expect((await acct("fid" in b ? "blob/get" : "blob/put", b, u.token)).status).toBe(400);
  });

  it("a 1:1 needs a live DM row; the S3 key is built from the session and the sorted pair", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    expect((await put(a, b.acc)).status).toBe(404);
    expect((await put(a, a.acc)).status).toBe(404);
    await dm(a, b);
    const r = await put(a, b.acc, 1234);
    expect(r.status).toBe(200);
    const fid = String(r.body.fid);
    expect(fid).toMatch(new RegExp(`^${dayOf(0)}\\.1234\\.[A-Za-z0-9_-]{22}$`));
    const [x, y] = [a.acc, b.acc].sort();
    expect(signed).toEqual([{ key: `f/d${x}_${y}/${fid}`, size: 1234 }]);
    // The peer reads it; a third account can't, with or without its own DM to either.
    blobs.objects.set(`f/d${x}_${y}/${fid}`, new Uint8Array(1234).fill(7));
    const g = await get(b, a.acc, fid);
    expect(g.status).toBe(200);
    expect(Buffer.from(String(g.body.ct), "base64url")).toHaveLength(1234);
    expect(g.body.parts).toBe(1);
    expect((await get(c, a.acc, fid)).status).toBe(404);
    await dm(c, a);
    expect((await get(c, a.acc, fid)).status).toBe(404); // another pair's scope: the object isn't there
    // An expired DM row is gone (read filter).
    const [d, e] = [await mkUser(), await mkUser()];
    await dm(d, e, Math.floor(Date.now() / 1000) - 1);
    expect((await put(d, e.acc)).status).toBe(404);
  });

  it("a group needs membership in ROOM.accs: a removed member gets 404 at once", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const r = await room(a, b);
    const p = await put(a, r, 100);
    expect(p.status).toBe(200);
    expect(signed[0]!.key).toBe(`f/r${r}/${String(p.body.fid)}`);
    expect((await put(c, r)).status).toBe(404);
    blobs.objects.set(signed[0]!.key, new Uint8Array(100));
    expect((await get(b, r, String(p.body.fid))).status).toBe(200);
    await store.put({ pk: `ROOM#${r}`, sk: "-", accs: [a.acc], admins: [a.acc] });
    expect((await get(b, r, String(p.body.fid))).status).toBe(404);
  });

  it("downloads in parts and counts the bytes served", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await dm(a, b);
    const size = 2 * PART + 5;
    const fid = String((await put(a, b.acc, size)).body.fid);
    const obj = new Uint8Array(size).map((_, i) => i % 251);
    blobs.objects.set(signed[0]!.key, obj);
    const parts: Uint8Array[] = [];
    for (let i = 0; i < 3; i++) {
      const g = await get(b, a.acc, fid, i);
      expect([g.status, g.body.parts]).toEqual([200, 3]);
      parts.push(Buffer.from(String(g.body.ct), "base64url"));
    }
    expect(Buffer.concat(parts).equals(Buffer.from(obj))).toBe(true);
    expect((await get(b, a.acc, fid, 3)).status).toBe(400);
    // A fid claiming another size names an object that isn't there.
    expect((await get(b, a.acc, fid.replace(`.${size}.`, ".5."))).status).toBe(404);
  });

  it("serves 29 days only (I4) and never a future day", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await dm(a, b);
    const old = `${dayOf(FILE_DAYS)}.10.${newId()}`;
    const [x, y] = [a.acc, b.acc].sort();
    blobs.objects.set(`f/d${x}_${y}/${old}`, new Uint8Array(10));
    expect((await get(b, a.acc, old)).status).toBe(200);
    expect((await get(b, a.acc, `${dayOf(FILE_DAYS + 1)}.10.${newId()}`)).status).toBe(404);
    expect((await get(b, a.acc, `${dayOf(-1)}.10.${newId()}`)).status).toBe(404);
  });

  it("limits uploads per account and per day, by count and by size", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await dm(a, b);
    for (let i = 0; i < LIMITS.puts; i++) expect((await put(a, b.acc, 100)).status).toBe(200);
    expect((await put(a, b.acc, 100)).status).toBe(429);
    const c = await mkUser();
    await dm(c, b);
    const big = MAX_SEALED;
    const n = Math.floor((LIMITS.putKib * 1024) / big);
    for (let i = 0; i < n; i++) expect((await put(c, b.acc, big)).status).toBe(200);
    expect((await put(c, b.acc, big)).status).toBe(429);
  });

  it("limits download bytes per account", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await dm(a, b);
    const fid = String((await put(a, b.acc, PART)).body.fid);
    blobs.objects.set(signed[0]!.key, new Uint8Array(PART));
    const n = Math.floor((LIMITS.getKib * 1024) / PART);
    for (let i = 0; i < n; i++) expect((await get(b, a.acc, fid)).status).toBe(200);
    expect((await get(b, a.acc, fid)).status).toBe(429);
  });
});

describe("unfurl route (I8, I13)", () => {
  it("passes the URL to the private Lambda and checks its answer", async () => {
    const u = await mkUser();
    const r = await acct("unfurl", { url: "https://example.com/a" }, u.token);
    expect(r).toEqual({ status: 200, body: { t: "A title", d: "", s: "example.com" } });
    expect(unfurled).toEqual(["https://example.com/a"]);
    for (const url of ["ftp://example.com/", "javascript:alert(1)", "https://a b.com/", `https://e.com/${"a".repeat(1000)}`])
      expect((await acct("unfurl", { url }, u.token)).status).toBe(400);
    deps.unfurl = async () => ({ t: "x".repeat(201), d: "", s: "" });
    expect((await acct("unfurl", { url: "https://example.com/" }, u.token)).status).toBe(404);
    deps.unfurl = async () => ({ t: "ok", d: "", s: "", img: "<script>", mime: "image/png" });
    expect((await acct("unfurl", { url: "https://example.com/" }, u.token)).status).toBe(404);
    deps.unfurl = async () => ({});
    expect((await acct("unfurl", { url: "https://example.com/" }, u.token)).status).toBe(404);
    deps.unfurl = async () => {
      throw new Error("TooManyRequestsException");
    };
    expect((await acct("unfurl", { url: "https://example.com/" }, u.token)).status).toBe(503);
    expect(logs.join("")).not.toContain("example.com");
  });

  it("limits previews per account per hour", async () => {
    const u = await mkUser();
    for (let i = 0; i < UNFURL.hour; i++) expect((await acct("unfurl", { url: `https://example.com/${i}` }, u.token)).status).toBe(200);
    expect((await acct("unfurl", { url: "https://example.com/x" }, u.token)).status).toBe(429);
  });
});
