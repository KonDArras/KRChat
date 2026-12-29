// Step 7 (I38, I39): history bundle routes, sealed epoch keys, deletion, and contact matching.
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { createHash, createHmac } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { deps, MemoryBlobs } = await import("./deps.ts");
const { MemoryStore } = await import("./store.ts");
const { issueSession, newId, newB32 } = await import("./kc.ts");
const { dayOf, PUTS_PER_DAY, KIB_PER_DAY, LISTS_PER_DAY, GETS_PER_DAY, arksOf } = await import("./arc.ts");
const { MAX_BUNDLE } = await import("../../shared/arc.ts");
const account = (await import("../handlers/account.ts")).handler;
const auth = (await import("../handlers/auth.ts")).handler;

let store: InstanceType<typeof MemoryStore>;
let blobs: InstanceType<typeof MemoryBlobs>;
let logs: string[];

beforeEach(() => {
  store = new MemoryStore();
  blobs = new MemoryBlobs();
  logs = [];
  deps.store = async () => store;
  deps.blobs = blobs;
  deps.param = async (n: string) => `test-${n}`;
  vi.spyOn(process.stdout, "write").mockImplementation((s) => (logs.push(String(s)), true));
});

type Res = { status: number; body: Record<string, unknown> };
async function call(lambda: typeof account, path: string, body: unknown, token?: string): Promise<Res> {
  const headers: Record<string, string> = { "x-origin-secret": "test-ORIGIN_SECRET_PARAM" };
  if (token) headers["x-kc-session"] = token;
  const r = (await lambda({ rawPath: path, body: JSON.stringify(body), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2)) as {
    statusCode: number;
    body: string;
  };
  return { status: r.statusCode, body: JSON.parse(r.body) as Record<string, unknown> };
}
const acct = (route: string, body: unknown, token?: string) => call(account, `/api/account/${route}`, body, token);
const match = (body: unknown, token?: string) => call(auth, "/api/auth/contacts/match", body, token);

type User = { acc: string; dev: string; token: string; handle: string };
let n = 0;
async function mkUser(email = `u${++n}@example.com`, status = "active"): Promise<User> {
  const acc = newId();
  const dev = newId();
  const handle = `user${++n}`;
  const emailH = createHmac("sha256", "test-PEPPER_PARAM").update(createHash("sha256").update(email).digest()).digest("base64url");
  await store.put({ pk: `ACC#${acc}`, sk: "PROFILE", handle, status, gen: 1, identityPk: newB32(), emailH });
  await store.put({ pk: `EM#${emailH}`, sk: "-", acc });
  await store.put({ pk: `ACC#${acc}`, sk: `DEV#${dev}`, dev, devicePk: newB32(), mlsPk: newB32(), credId: newId() });
  return { acc, dev, handle, token: ((await issueSession(acc, dev, 1)) as { token: string }).token };
}
const sha = (s: string) => createHash("sha256").update(s).digest("base64url");
const ct = (s = "sealed") => Buffer.from(s).toString("base64url");

describe("history bundles (I38)", () => {
  it("needs a session and a strict, capped body", async () => {
    const u = await mkUser();
    const chat = newId();
    for (const r of ["arc/put", "arc/list", "arc/get", "arc/key"]) expect((await acct(r, {})).status).toBe(401);
    expect((await acct("arc/put", { chat, day: dayOf(), ct: ct(), x: 1 }, u.token)).status).toBe(400);
    expect((await acct("arc/put", { chat, day: dayOf(), ct: "not base64!" }, u.token)).status).toBe(400);
    expect((await acct("arc/put", { chat, day: dayOf(), ct: "A".repeat(530_000) }, u.token)).status).toBe(413);
    expect((await acct("arc/get", { items: [] }, u.token)).status).toBe(400);
  });

  it("stores under the caller's account and device, and reads back only the caller's", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const chat = newId();
    expect((await acct("arc/put", { chat, day: dayOf(), ct: ct("today") }, a.token)).status).toBe(200);
    expect((await acct("arc/put", { chat, day: dayOf(1), ct: ct("yesterday") }, a.token)).status).toBe(200);
    expect([...blobs.objects.keys()].sort()).toEqual([`arc/${a.acc}/${chat}/${dayOf(1)}/${a.dev}`, `arc/${a.acc}/${chat}/${dayOf()}/${a.dev}`].sort());
    const list = await acct("arc/list", {}, a.token);
    expect(list.body.items).toHaveLength(2);
    const got = await acct("arc/get", { items: list.body.items }, a.token);
    expect((got.body.items as { ct: string }[]).map((i) => Buffer.from(i.ct, "base64url").toString()).sort()).toEqual(["today", "yesterday"]);
    // Another account asking for the same refs gets nothing: the account comes from the session (I5).
    expect((await acct("arc/list", {}, b.token)).body.items).toEqual([]);
    expect((await acct("arc/get", { items: list.body.items }, b.token)).body.items).toEqual([]);
  });

  it("writes only today or yesterday, and serves only the last 28 days (I4)", async () => {
    const u = await mkUser();
    const chat = newId();
    for (const day of [dayOf(2), dayOf(-1), "20991231", "20000101"])
      expect((await acct("arc/put", { chat, day, ct: ct() }, u.token)).status).toBe(400);
    // An object the lifecycle has not removed yet is not served.
    blobs.objects.set(`arc/${u.acc}/${chat}/${dayOf(29)}/${u.dev}`, new Uint8Array([1]));
    blobs.objects.set(`arc/${u.acc}/${chat}/${dayOf(28)}/${u.dev}`, new Uint8Array([2]));
    const items = (await acct("arc/list", {}, u.token)).body.items as { day: string }[];
    expect(items.map((i) => i.day)).toEqual([dayOf(28)]);
    const old = { chat, day: dayOf(29), dev: u.dev };
    expect((await acct("arc/get", { items: [old] }, u.token)).body).toEqual({ items: [], rest: [] });
  });

  it("caps PUTs per account per day (I13)", async () => {
    const u = await mkUser();
    const chat = newId();
    for (let i = 0; i < PUTS_PER_DAY; i++) await acct("arc/put", { chat, day: dayOf(), ct: ct() }, u.token);
    expect((await acct("arc/put", { chat, day: dayOf(), ct: ct() }, u.token)).status).toBe(429);
  });

  it("caps lists and gets per account per day, and refuses duplicate refs (I13)", async () => {
    const u = await mkUser();
    const ref = { chat: newId(), day: dayOf(), dev: u.dev };
    expect((await acct("arc/get", { items: [ref, ref] }, u.token)).status).toBe(400);
    for (let i = 0; i < LISTS_PER_DAY; i++) expect((await acct("arc/list", {}, u.token)).status).toBe(200);
    expect((await acct("arc/list", {}, u.token)).status).toBe(429);
    for (let i = 0; i < GETS_PER_DAY; i++) expect((await acct("arc/get", { items: [ref] }, u.token)).status).toBe(200);
    expect((await acct("arc/get", { items: [ref] }, u.token)).status).toBe(429);
  });

  it("caps bundle KiB per account per day", async () => {
    const u = await mkUser();
    const full = Buffer.alloc(MAX_BUNDLE, 1).toString("base64url");
    for (let i = 0; i < Math.floor(KIB_PER_DAY / (MAX_BUNDLE / 1024)); i++)
      expect((await acct("arc/put", { chat: newId(), day: dayOf(), ct: full }, u.token)).status).toBe(200);
    expect((await acct("arc/put", { chat: newId(), day: dayOf(), ct: full }, u.token)).status).toBe(429);
  });

  it("returns the rest when a response is full", async () => {
    const u = await mkUser();
    const big = new Uint8Array(1024 * 1024);
    const refs = [];
    for (let i = 0; i < 5; i++) {
      const chat = newId();
      blobs.objects.set(`arc/${u.acc}/${chat}/${dayOf()}/${u.dev}`, big);
      refs.push({ chat, day: dayOf(), dev: u.dev });
    }
    const r = await acct("arc/get", { items: refs }, u.token);
    expect((r.body.items as unknown[]).length).toBe(3);
    expect(r.body.rest).toEqual(refs.slice(3));
  });

  it("keeps sealed epoch keys for recovery, the newest 16, and deletion removes bundles and keys", async () => {
    const u = await mkUser();
    const ark = (e: number, fill = 7) => {
      const b = Buffer.alloc(44, fill);
      b.writeUInt32BE(e, 0);
      return b.toString("base64url");
    };
    expect((await acct("arc/key", { ark: ark(0) }, u.token)).status).toBe(400);
    expect((await acct("arc/key", { ark: ark(2 ** 20) }, u.token)).status).toBe(400);
    expect((await acct("arc/key", { ark: ark(2) }, u.token)).body.code).toBe("bad_epoch"); // epochs go up by one
    expect((await acct("arc/key", { ark: ark(1) }, u.token)).status).toBe(200);
    expect((await acct("arc/key", { ark: ark(1) }, u.token)).status).toBe(200); // a retry of the same record
    const taken = await acct("arc/key", { ark: ark(1, 8) }, u.token);
    expect([taken.status, taken.body.code]).toEqual([409, "epoch_taken"]);
    for (let e = 2; e <= 7; e++) await acct("arc/key", { ark: ark(e) }, u.token);
    expect((await acct("arc/key", { ark: ark(8) }, u.token)).status).toBe(429); // 10 calls a day, the refusals included
    expect(await arksOf(store, u.acc)).toEqual(Array.from({ length: 7 }, (_, i) => ark(i + 1)));
    for (let e = 11; e <= 20; e++) await store.put({ pk: `ACC#${u.acc}`, sk: `ARK#${String(e).padStart(10, "0")}`, ark: ark(e) });
    expect((await arksOf(store, u.acc)).length).toBe(16);

    blobs.objects.set(`arc/${u.acc}/${newId()}/${dayOf()}/${u.dev}`, new Uint8Array([1]));
    const other = await mkUser();
    blobs.objects.set(`arc/${other.acc}/${newId()}/${dayOf()}/${other.dev}`, new Uint8Array([1]));
    const { sweepArchive } = await import("./arc.ts");
    await sweepArchive(store, u.acc);
    expect([...blobs.objects.keys()].every((k) => k.startsWith(`arc/${other.acc}/`))).toBe(true);
    expect(await arksOf(store, u.acc)).toEqual([]);
  });

  it("logs no keys or ciphertext (I7)", async () => {
    const u = await mkUser();
    const chat = newId();
    await acct("arc/put", { chat, day: dayOf(), ct: ct("secret-bundle") }, u.token);
    expect(logs.join("")).not.toContain(chat);
    expect(logs.join("")).not.toContain(ct("secret-bundle"));
  });
});

describe("contact matching (I39)", () => {
  it("matches active accounts by email hash, never the caller, and stores nothing", async () => {
    const me = await mkUser("me@example.com");
    const friend = await mkUser("friend@example.com");
    await mkUser("gone@example.com", "disabled");
    expect((await match({ hashes: [sha("friend@example.com")] })).status).toBe(401);
    const before = store.writes.length;
    const r = await match({ hashes: [sha("friend@example.com"), sha("me@example.com"), sha("gone@example.com"), sha("nobody@example.com")] }, me.token);
    expect(r.status).toBe(200);
    expect(r.body.matches).toEqual([{ acc: friend.acc, handle: friend.handle }]);
    // Only rate-limit counters were written; no hash and no result.
    expect(store.writes.slice(before).every((w) => w.pk.startsWith("RL#"))).toBe(true);
    expect(logs.join("")).not.toContain(sha("friend@example.com"));
    // An account that blocked the caller is not found.
    await store.put({ pk: `ACC#${friend.acc}`, sk: `BLK#${me.acc}` });
    expect((await match({ hashes: [sha("friend@example.com")] }, me.token)).body.matches).toEqual([]);
  });

  it("refuses duplicates and oversize lists, and caps calls and hashes per day (I13)", async () => {
    const me = await mkUser();
    const h = sha("x@example.com");
    expect((await match({ hashes: [h, h] }, me.token)).status).toBe(400);
    expect((await match({ hashes: Array.from({ length: 501 }, (_, i) => sha(`${i}@x`)) }, me.token)).status).toBe(400);
    expect((await match({ hashes: [h], extra: 1 }, me.token)).status).toBe(400);
    for (let i = 0; i < 2; i++) expect((await match({ hashes: Array.from({ length: 500 }, (_, k) => sha(`${i}-${k}@x`)) }, me.token)).status).toBe(200);
    expect((await match({ hashes: [sha("one-more@x")] }, me.token)).status).toBe(429); // 1,000 hashes
    const other = await mkUser();
    for (let i = 0; i < 3; i++) expect((await match({ hashes: [sha(`${i}@y`)] }, other.token)).status).toBe(200);
    expect((await match({ hashes: [sha("4@y")] }, other.token)).status).toBe(429); // 3 calls
  });
});
