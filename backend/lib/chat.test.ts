// Step 5 slice A routes on the in-memory store: auth (401), membership (404, I5), schemas (400, I6), own rate
// limits (429, I13), retention (expiresAt, sweeps, I4), the KeyPackage claim and send dedup.
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
const VAPID = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString();

const { deps } = await import("./deps.ts");
const { MemoryStore, nowSec } = await import("./store.ts");
const { issueSession, newId, newB32 } = await import("./kc.ts");
const account = (await import("../handlers/account.ts")).handler;
const { sweepDevice, sweepAccount, devicesChanged } = await import("./chat.ts");
const { ROUTES } = await import("./registry.ts");
const ws = (await import("../handlers/ws.ts")).handler;

let store: InstanceType<typeof MemoryStore>;
let logs: string[];
let posts: [string, string][];
let closed: string[];
let pushes: { url: string; headers: Record<string, string>; body?: Buffer }[];
let pushStatus: number;

beforeEach(() => {
  store = new MemoryStore();
  logs = [];
  deps.store = async () => store;
  deps.param = async (n: string) => (n === "VAPID_KEY_PARAM" ? VAPID : `test-${n}`);
  posts = [];
  closed = [];
  pushes = [];
  pushStatus = 201;
  deps.wsPost = async (conn, data) => (posts.push([conn, data]), !conn.startsWith("gone"));
  deps.wsClose = async (conn) => void closed.push(conn);
  deps.pushPost = async (url, headers, body) => (pushes.push({ url, headers, ...(body ? { body } : {}) }), pushStatus);
  vi.spyOn(process.stdout, "write").mockImplementation((s) => (logs.push(String(s)), true));
});

type Res = { status: number; body: Record<string, unknown> };
async function call(route: string, body: unknown, token?: string, raw?: string): Promise<Res> {
  const headers: Record<string, string> = { "x-origin-secret": "test-ORIGIN_SECRET_PARAM" };
  if (token) headers["x-kc-session"] = token;
  const r = (await account({ rawPath: `/api/account/${route}`, body: raw ?? JSON.stringify(body), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2)) as {
    statusCode: number;
    body: string;
  };
  return { status: r.statusCode, body: JSON.parse(r.body) as Record<string, unknown> };
}

const sig = () => newB32() + newB32().slice(0, 43);
type User = { acc: string; dev: string; handle: string; token: string; tokens: string[] };
let n = 0;
/** An active account with `devices` devices, seeded as signup would leave it. */
async function mkUser(devices = 1): Promise<User> {
  const acc = newId();
  const handle = `user${++n}`;
  await store.put({ pk: `ACC#${acc}`, sk: "PROFILE", handle, status: "active", gen: 1, identityPk: newB32() });
  await store.put({ pk: `H#${handle}`, sk: "-", acc });
  const tokens = [];
  const devs = [];
  for (let i = 0; i < devices; i++) {
    const dev = newId();
    devs.push(dev);
    await store.put({ pk: `ACC#${acc}`, sk: `DEV#${dev}`, dev, devicePk: newB32(), mlsPk: newB32(), deviceCert: sig(), credId: newId() });
    tokens.push(((await issueSession(acc, dev, 1)) as { token: string }).token);
  }
  return { acc, dev: devs[0]!, handle, token: tokens[0]!, tokens };
}
const kp = () => "kp" + newId();
async function upload(u: User, count = 3, token = u.token) {
  return call("keys/upload", { kps: Array.from({ length: count }, kp), lastResort: kp() }, token);
}
/** A 1:1 between friends; message requests have their own tests below. */
async function chat(a: User, b: User, restart = false) {
  for (const [x, y] of [[a, b], [b, a]] as const) await store.put({ pk: `ACC#${x.acc}`, sk: `FR#${y.acc}`, st: "ok" });
  return call("chat/create", { peer: b.acc, restart }, a.token);
}
const send = (u: User, grp: string, mid = newId(), token = u.token, ct = "Y2lwaGVy") =>
  call("chat/send", { grp, kind: "app", mid, ct }, token);
const items = async (token: string) => ((await call("inbox", {}, token)).body.items as { id: string; grp: string; kind: string; ct: string }[]);

describe("auth and schemas (I5, I6)", () => {
  it("every chat route needs a session", async () => {
    for (const r of ["keys/upload", "dir/handle", "dir/group", "chat/create", "chat/send", "inbox", "ack"])
      expect((await call(r, {})).status, r).toBe(401);
  });

  it("rejects unknown fields, oversize ciphertext and bad ids", async () => {
    const a = await mkUser();
    const b = await mkUser();
    await upload(b);
    const grp = String((await chat(a, b)).body.grp);
    const bad: [string, unknown][] = [
      ["inbox", { dev: b.dev }],
      ["chat/send", { grp, kind: "app", mid: newId(), ct: "x".repeat(18_433) }],
      ["chat/send", { grp, kind: "app", mid: newId(), ct: "not base64!" }],
      ["chat/send", { grp, kind: "commit", mid: newId(), ct: "AAAA" }],
      ["chat/send", { grp, kind: "app", mid: newId(), ct: "AAAA", from: b.acc }],
      ["ack", { ids: ["01234"] }],
      ["ack", { ids: [] }],
      ["dir/handle", { handle: "Bad Handle" }],
      ["keys/upload", { kps: Array.from({ length: 21 }, kp) }],
      ["keys/upload", { kps: ["x".repeat(1025)] }],
      ["chat/create", { peer: b.acc }],
    ];
    for (const [r, body] of bad) expect((await call(r, body, a.token)).status, `${r} ${JSON.stringify(body).slice(0, 60)}`).toBe(400);
    // The largest allowed ciphertext fits the route's body cap.
    expect((await send(a, grp, newId(), a.token, "A".repeat(18_432))).status).toBe(200);
  });
});

describe("directory", () => {
  it("dir/handle: exact handle, same 404 for unknown, self, disabled, deleted and reserved", async () => {
    const a = await mkUser();
    const b = await mkUser(2);
    const r = await call("dir/handle", { handle: b.handle }, a.token);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ acc: b.acc, handle: b.handle });
    expect((r.body.devices as unknown[]).length).toBe(2);
    expect(Object.keys((r.body.devices as object[])[0]!).sort()).toEqual(["dev", "deviceCert", "devicePk", "mlsPk"]);

    const c = await mkUser();
    await store.set({ pk: `ACC#${c.acc}`, sk: "PROFILE" }, { status: "disabled" });
    await store.put({ pk: "H#reserved", sk: "-", acc: "" });
    for (const handle of ["nobody", a.handle, c.handle, "reserved"]) {
      const x = await call("dir/handle", { handle }, a.token);
      expect([x.status, x.body], handle).toEqual([404, { code: "not_found" }]);
    }
  });

  it("dir/handle: 30 lookups per hour per account (I13)", async () => {
    const a = await mkUser();
    for (let i = 0; i < 30; i++) expect((await call("dir/handle", { handle: "nobody" }, a.token)).status).toBe(404);
    expect((await call("dir/handle", { handle: "nobody" }, a.token)).status).toBe(429);
  });

  it("dir/group: members only, 404 for anyone else", async () => {
    const [a, b, eve] = [await mkUser(), await mkUser(), await mkUser()];
    await upload(b);
    const grp = String((await chat(a, b)).body.grp);
    const r = await call("dir/group", { grp }, b.token);
    expect(r.status).toBe(200);
    expect((r.body.members as { acc: string }[]).map((m) => m.acc).sort()).toEqual([a.acc, b.acc].sort());
    expect((await call("dir/group", { grp }, eve.token)).status).toBe(404);
    expect((await call("dir/group", { grp: newId() }, a.token)).status).toBe(404);
  });
});

describe("keys", () => {
  it("stores at most 20 one-time packages per device, with a 27-day expiry, and reports them in me", async () => {
    const a = await mkUser();
    expect((await upload(a, 15)).body).toEqual({ count: 15, lastResort: true });
    expect((await upload(a, 6)).status).toBe(409);
    expect((await upload(a, 5)).body).toEqual({ count: 20, lastResort: true });
    const rows = await store.query(`DEV#${a.dev}`, "KP");
    expect(rows.length).toBe(21);
    for (const r of rows) expect(r.expiresAt).toBeLessThanOrEqual(nowSec() + 27 * 86_400);
    expect((await call("me", {}, a.token)).body.keys).toEqual({ count: 20, lastResort: true });
  });

  it("10 uploads per device per day (I13)", async () => {
    const a = await mkUser();
    for (let i = 0; i < 10; i++) expect((await call("keys/upload", { kps: [] }, a.token)).status).toBe(200);
    expect((await call("keys/upload", { kps: [] }, a.token)).status).toBe(429);
  });

  it("a claim takes one-time packages once and keeps the last-resort one", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await call("keys/upload", { kps: ["one"], lastResort: "last" }, b.token);
    const first = await chat(a, b);
    expect(first.body.kps).toEqual([{ acc: b.acc, dev: b.dev, kp: "one" }]);
    const again = await chat(a, b, true);
    expect(again.body.kps).toEqual([{ acc: b.acc, dev: b.dev, kp: "last" }]);
    expect((await call("me", {}, b.token)).body.keys).toEqual({ count: 0, lastResort: true });
  });
});

describe("chat/create", () => {
  it("one live 1:1 per pair; members and a package for every device but the caller's", async () => {
    const a = await mkUser(2);
    const b = await mkUser(2);
    await upload(b, 3, b.tokens[0]);
    await upload(b, 3, b.tokens[1]);
    await upload(a, 3, a.tokens[1]);
    const r = await chat(a, b);
    expect(r.status).toBe(200);
    expect(r.body.created).toBe(true);
    expect((r.body.kps as { dev: string }[]).map((k) => k.dev)).not.toContain(a.dev);
    expect((r.body.kps as unknown[]).length).toBe(3);
    expect((r.body.members as unknown[]).length).toBe(2);
    // The peer asking for the same pair gets the same group, and claims nothing.
    const r2 = await call("chat/create", { peer: a.acc, restart: false }, b.token);
    expect([r2.body.grp, r2.body.created, r2.body.kps]).toEqual([r.body.grp, false, []]);
    const meta = await store.get({ pk: `GRP#${String(r.body.grp)}`, sk: "META" });
    expect(meta!.expiresAt).toBeGreaterThan(nowSec() + 29 * 86_400);
  });

  it("404 for self, unknown and disabled peers; 409 when a peer device has no packages", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    expect((await chat(a, a)).status).toBe(404);
    expect((await call("chat/create", { peer: newId(), restart: false }, a.token)).status).toBe(404);
    expect((await chat(a, b)).body).toEqual({ code: "no_keys" });
    await store.set({ pk: `ACC#${b.acc}`, sk: "PROFILE" }, { status: "disabled" });
    await upload(b);
    expect((await chat(a, b)).status).toBe(404);
  });

  it("a restart replaces the group for both; 3 restarts per pair per day", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await upload(a, 10);
    await upload(b, 10);
    const old = String((await chat(a, b)).body.grp);
    const fresh = await chat(a, b, true);
    expect(fresh.body.created).toBe(true);
    expect(fresh.body.grp).not.toBe(old);
    expect((await send(b, old)).status).toBe(404);
    expect((await send(b, String(fresh.body.grp))).status).toBe(200);
    expect((await chat(b, a, true)).status).toBe(200);
    expect((await chat(a, b, true)).status).toBe(200);
    expect((await chat(b, a, true)).status).toBe(429);
  });

  it("two restarts at once: one wins, the other gets the winner's group; no orphan group stays", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await upload(a, 10);
    await upload(b, 10);
    const old = String((await chat(a, b)).body.grp);
    const [ra, rb] = await Promise.all([chat(a, b, true), chat(b, a, true)]);
    expect([ra.body.created, rb.body.created].sort()).toEqual([false, true]);
    expect(ra.body.grp).toBe(rb.body.grp);
    const live = [...store.rows.values()].filter((r) => r.pk.startsWith("GRP#") && (r.expiresAt as number) > nowSec());
    expect(live.map((r) => r.pk)).toEqual([`GRP#${String(ra.body.grp)}`]);
    expect(ra.body.grp).not.toBe(old);
  });

  it("10 creates per hour per account (I13)", async () => {
    const a = await mkUser();
    for (let i = 0; i < 10; i++) expect((await call("chat/create", { peer: newId(), restart: false }, a.token)).status).toBe(404);
    expect((await call("chat/create", { peer: newId(), restart: false }, a.token)).status).toBe(429);
  });
});

describe("send, inbox, ack", () => {
  async function pair() {
    const a = await mkUser();
    const b = await mkUser(2);
    await upload(b, 3, b.tokens[0]);
    await upload(b, 3, b.tokens[1]);
    const grp = String((await chat(a, b)).body.grp);
    return { a, b, grp };
  }

  it("fans out to every member device but the sender's, 30-day rows, no sender stored", async () => {
    const { a, b, grp } = await pair();
    const r = await send(b, grp, newId(), b.tokens[0]);
    expect(r.status).toBe(200);
    expect(await items(b.tokens[0]!)).toEqual([]);
    const [x] = await items(a.token);
    expect(x).toEqual({ id: r.body.id, grp, kind: "app", ct: "Y2lwaGVy" });
    expect((await items(b.tokens[1]!)).map((i) => i.id)).toEqual([r.body.id]);
    const row = await store.get({ pk: `DEV#${a.dev}`, sk: `MSG#${String(r.body.id)}` });
    expect(row!.expiresAt).toBeGreaterThan(nowSec() + 29 * 86_400);
    expect(Object.keys(row!).sort()).toEqual(["ct", "expiresAt", "grp", "kind", "pk", "sk"]);
  });

  it("a non-member gets 404, and can't read or ack someone else's inbox", async () => {
    const { a, grp } = await pair();
    const eve = await mkUser();
    expect((await send(eve, grp)).status).toBe(404);
    const id = String((await send(a, grp)).body.id);
    expect((await call("ack", { ids: [id] }, eve.token)).status).toBe(200);
    expect(await items(eve.token)).toEqual([]);
  });

  it("a retried mid delivers once", async () => {
    const { a, b, grp } = await pair();
    const mid = newId();
    const r1 = await send(a, grp, mid);
    const r2 = await send(a, grp, mid);
    expect(r2.body.id).toBe(r1.body.id);
    expect((await items(b.token)).length).toBe(1);
  });

  it("ack deletes only this device's rows; inbox is oldest first and paged", async () => {
    const { a, b, grp } = await pair();
    const ids = [];
    for (let i = 0; i < 3; i++) ids.push(String((await send(a, grp)).body.id));
    expect((await items(b.token)).map((i) => i.id)).toEqual([...ids].sort());
    expect((await call("ack", { ids: [ids[0], ids[1]] }, b.token)).status).toBe(200);
    expect((await items(b.token)).map((i) => i.id)).toEqual([ids[2]]);
    expect((await items(b.tokens[1]!)).length).toBe(3);
    for (let i = 0; i < 60; i++)
      await store.put({ pk: `DEV#${b.dev}`, sk: `MSG#${String(i).padStart(13, "0")}AAAAAAAA`, grp, kind: "app", ct: "AA", expiresAt: nowSec() + 99 });
    expect((await items(b.token)).length).toBe(50);
  });

  it("M1: sends are weighed by size: full-size messages hit the KB budget long before the count limit (I13)", async () => {
    const { a, grp } = await pair();
    const big = "A".repeat(18_432); // 18 units
    expect((await send(a, grp, newId(), a.token, big)).status).toBe(200);
    expect((await send(a, grp, newId(), a.token, big)).status).toBe(200);
    expect((await send(a, grp, newId(), a.token, big)).status).toBe(429); // 54 > 40 units a minute
    expect((await send(a, grp)).status).toBe(200); // a small one still fits (37 of 40)
  });

  it("M1: an inbox page stops at about 256 KB of ciphertext, but always holds one row", async () => {
    const { b, grp } = await pair();
    for (let i = 0; i < 20; i++)
      await store.put({ pk: `DEV#${b.dev}`, sk: `MSG#${String(i).padStart(13, "0")}AAAAAAAA`, grp, kind: "app", ct: "A".repeat(18_432), expiresAt: nowSec() + 99 });
    expect((await items(b.token)).length).toBe(14); // 14 × 18,432 = 258,048 fits in 262,144; 15 do not
  });

  it("drops expired rows (read filter, I4)", async () => {
    const { b, grp } = await pair();
    await store.put({ pk: `DEV#${b.dev}`, sk: "MSG#0000000000000AAAAAAAA", grp, kind: "app", ct: "AA", expiresAt: nowSec() - 1 });
    expect(await items(b.token)).toEqual([]);
  });

  it("409 members_changed when a member's devices differ from the group's", async () => {
    const { a, b, grp } = await pair();
    const second = (await store.query(`ACC#${b.acc}`, "DEV#"))[1]!;
    await store.del({ pk: second.pk, sk: second.sk });
    expect((await send(a, grp)).body).toEqual({ code: "members_changed" });
  });

  it("sliding TTL: a send refreshes group, membership and pair rows once they are a day old", async () => {
    const { a, b, grp } = await pair();
    const old = nowSec() + 10 * 86_400;
    const keys = [
      { pk: `GRP#${grp}`, sk: "META" },
      { pk: `ACC#${a.acc}`, sk: `MEM#${grp}` },
      { pk: `ACC#${b.acc}`, sk: `MEM#${grp}` },
      { pk: String((await store.get({ pk: `GRP#${grp}`, sk: "META" }))!.dm), sk: "-" },
    ];
    for (const k of keys) await store.set(k, { expiresAt: old });
    await send(a, grp);
    for (const k of keys) expect((await store.get(k))!.expiresAt, k.pk).toBeGreaterThan(nowSec() + 29 * 86_400);
  });

  it("own counters: send 20 per minute, inbox and ack 90 per 10 minutes, none in the generic 120 (I13)", async () => {
    const { a, b, grp } = await pair();
    for (let i = 0; i < 20; i++) expect((await send(a, grp)).status).toBe(200);
    expect((await send(a, grp)).status).toBe(429);
    for (let i = 0; i < 90; i++) expect((await call("inbox", {}, b.token)).status).toBe(200);
    expect((await call("inbox", {}, b.token)).status).toBe(429);
    for (let i = 0; i < 90; i++) expect((await call("ack", { ids: ["0000000000000AAAAAAAA"] }, b.token)).status).toBe(200);
    expect((await call("ack", { ids: ["0000000000000AAAAAAAA"] }, b.token)).status).toBe(429);
    // 180 own-counter calls later the generic session counter holds only b's two setup uploads.
    const generic = await store.query(`RL#acc#${b.acc}`, "");
    expect(generic.map((r) => r.n)).toEqual([2]);
    for (const r of ["account/chat/send", "account/inbox", "account/ack"]) expect(ROUTES[r as keyof typeof ROUTES]).toMatchObject({ own: true });
  });
});

describe("retention sweeps (I4)", () => {
  it("device removal sweep leaves no KP, MSG or SENT rows for the device", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await upload(b);
    const grp = String((await chat(a, b)).body.grp);
    await send(a, grp);
    await send(b, grp);
    await sweepDevice(store, b.dev);
    expect([...store.rows.values()].filter((r) => r.pk === `DEV#${b.dev}`)).toEqual([]);
  });

  it("account deletion removes its devices' rows and every chat of the account, for both members", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await upload(b);
    await upload(a);
    const grp = String((await chat(a, b)).body.grp);
    await send(a, grp);
    await send(b, grp);
    // Deletion needs a step-up assertion; this calls the sweep the route runs after its transaction.
    const { sweepAccount } = await import("./chat.ts");
    await sweepDevice(store, a.dev);
    await sweepAccount(store, a.acc);
    const left = [...store.rows.values()].filter(
      (r) => r.pk === `DEV#${a.dev}` || r.pk === `GRP#${grp}` || r.sk === `MEM#${grp}` || r.pk.startsWith("DM#"),
    );
    expect(left).toEqual([]);
    expect((await send(b, grp)).status).toBe(404);
  });
});

it("logs carry no handle, group id or ciphertext (I7)", async () => {
  const [a, b] = [await mkUser(), await mkUser()];
  await upload(b);
  const grp = String((await chat(a, b)).body.grp);
  await call("dir/handle", { handle: b.handle }, a.token);
  await send(a, grp, newId(), a.token, "c2VjcmV0Y3Q");
  const all = logs.join("");
  for (const s of [b.handle, grp, "c2VjcmV0Y3Q", b.acc]) expect(all).not.toContain(s);
});

// Step 5 slice B: the WebSocket ping and the empty Web Push.
describe("ws and push (I31, I32, I9)", () => {
  process.env.APP_ORIGIN = "https://chat.example.org";
  const APP = "https://chat.example.org";
  const EP = "https://fcm.googleapis.com/fcm/send/abc123";
  const wsEv = (routeKey: string, conn: string, headers: Record<string, string> = {}) =>
    ws({ requestContext: { routeKey, connectionId: conn }, headers } as never) as Promise<{ statusCode: number; headers?: Record<string, string> }>;
  const connect = (u: User, conn: string, origin = APP, proto = `kc, ${u.token}`) =>
    wsEv("$connect", conn, { Origin: origin, "Sec-WebSocket-Protocol": proto });
  async function pair() {
    const a = await mkUser();
    const b = await mkUser();
    await upload(b);
    return { a, b, grp: String((await chat(a, b)).body.grp) };
  }

  it("$connect: wrong origin 403, no, forged or old-generation token 401; nothing stored", async () => {
    const a = await mkUser();
    expect((await connect(a, "c1", "https://evil.test")).statusCode).toBe(403);
    expect((await connect(a, "c1", APP, "kc")).statusCode).toBe(401);
    expect((await connect(a, "c1", APP, `kc, ${a.token}x`)).statusCode).toBe(401);
    expect((await connect(a, "c1", APP, `other, ${a.token}`)).statusCode).toBe(401);
    expect((await wsEv("$connect", "c1", { "Sec-WebSocket-Protocol": `kc, ${a.token}` })).statusCode).toBe(403);
    await store.set({ pk: `ACC#${a.acc}`, sk: "PROFILE" }, { gen: 2 });
    expect((await connect(a, "c1", APP)).statusCode).toBe(401);
    expect(await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" })).toBeUndefined();
  });

  it("$connect: a live session opens, echoes the subprotocol, and a second connect closes the first", async () => {
    const a = await mkUser();
    const r = await connect(a, "c1");
    expect(r).toEqual({ statusCode: 200, headers: { "Sec-WebSocket-Protocol": "kc" } });
    expect((await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" }))?.conn).toBe("c1");
    await connect(a, "c2");
    expect(closed).toEqual(["c1"]);
    await wsEv("$disconnect", "c1"); // the old one's disconnect leaves the new row alone
    expect((await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" }))?.conn).toBe("c2");
    await wsEv("$disconnect", "c2");
    expect(await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" })).toBeUndefined();
    expect(await store.get({ pk: "CONN#c2", sk: "-" })).toBeUndefined();
  });

  it("any client frame closes the connection", async () => {
    expect((await wsEv("$default", "c9")).statusCode).toBe(400);
    expect(closed).toEqual(["c9"]);
  });

  it("a send pings a connected device with exactly {\"t\":\"mail\"} and pushes nothing", async () => {
    const { a, b, grp } = await pair();
    await connect(b, "cb");
    await call("push/subscribe", { endpoint: EP }, b.token);
    expect((await send(a, grp)).status).toBe(200);
    expect(posts).toEqual([["cb", '{"t":"mail"}']]);
    expect(pushes).toEqual([]);
  });

  it("an offline device gets one empty push per 60 s with a valid VAPID header; a gone socket falls back to push", async () => {
    const { a, b, grp } = await pair();
    expect((await call("push/subscribe", { endpoint: EP }, b.token)).status).toBe(200);
    expect((await call("me", {}, b.token)).body.push).toBe(true);
    await send(a, grp);
    await send(a, grp);
    expect(pushes.length).toBe(1);
    const { url, headers } = pushes[0]!;
    expect(url).toBe(EP);
    expect(Object.keys(headers).sort()).toEqual(["Authorization", "TTL", "Urgency"]); // no body, no content headers
    const [, jwt, k] = /^vapid t=([^,]+), k=(.+)$/.exec(headers.Authorization!)!;
    const [h, body, sig] = jwt!.split(".");
    const claims = JSON.parse(Buffer.from(body!, "base64url").toString());
    expect(claims).toMatchObject({ aud: "https://fcm.googleapis.com", sub: "https://chat.example.org" });
    const { createPublicKey, verify } = await import("node:crypto");
    const raw = Buffer.from(k!, "base64url");
    const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" });
    expect(verify("sha256", Buffer.from(`${h}.${body}`), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(sig!, "base64url"))).toBe(true);
    expect(k).toBe((await call("me", {}, b.token)).body.vapid);

    await store.del({ pk: `DEV#${b.dev}`, sk: "PUSHED" });
    await store.put({ pk: `DEV#${b.dev}`, sk: "CONN", conn: "gone1" });
    await store.put({ pk: "CONN#gone1", sk: "-", acc: b.acc, dev: b.dev });
    await send(a, grp);
    expect(pushes.length).toBe(2);
    expect(await store.get({ pk: `DEV#${b.dev}`, sk: "CONN" })).toBeUndefined();
  });

  it("410 from the push service removes the endpoint; a failing push never fails the send", async () => {
    const { a, b, grp } = await pair();
    await call("push/subscribe", { endpoint: EP }, b.token);
    pushStatus = 410;
    expect((await send(a, grp)).status).toBe(200);
    expect((await call("me", {}, b.token)).body.push).toBe(false);
    await call("push/subscribe", { endpoint: EP }, b.token);
    await store.del({ pk: `DEV#${b.dev}`, sk: "PUSHED" });
    deps.pushPost = async () => {
      throw new Error("timeout");
    };
    expect((await send(a, grp)).status).toBe(200);
  });

  it("endpoint allowlist: only https push services, no look-alikes, ports or userinfo (SSRF)", async () => {
    const a = await mkUser();
    const good = [EP, "https://web.push.apple.com/QGx", "https://updates.push.services.mozilla.com/wpush/v2/x", "https://wns2-par02p.notify.windows.com/w/?token=x"];
    const bad = [
      "http://fcm.googleapis.com/fcm/send/x",
      "https://fcm.googleapis.com.evil.test/x",
      "https://evilfcm.googleapis.com/x",
      "https://fcm.googleapis.com:8443/x",
      "https://user@fcm.googleapis.com/x",
      "https://push.apple.com.evil.test/x",
      "https://169.254.169.254/latest",
      "https://localhost/x",
      "https://fcm.googleapis.com/" + "x".repeat(1024),
    ];
    for (const endpoint of good) expect((await call("push/subscribe", { endpoint }, a.token)).status, endpoint).toBe(200);
    for (const endpoint of bad) expect((await call("push/subscribe", { endpoint }, a.token)).status, endpoint).toBe(400);
    expect((await call("push/subscribe", { endpoint: EP })).status).toBe(401);
    expect((await call("push/unsubscribe", {}, a.token)).status).toBe(200);
    expect((await call("me", {}, a.token)).body.push).toBe(false);
  });

  it("no push to the sender's own other device; device removal closes its socket (I31)", async () => {
    const a = await mkUser(2);
    const b = await mkUser();
    await upload(b);
    await store.set({ pk: `ACC#${a.acc}`, sk: `DEV#${a.dev}` }, {});
    const grp = String((await chat(a, b)).body.grp);
    await call("push/subscribe", { endpoint: EP }, a.tokens[1]);
    await send(a, grp);
    expect(pushes).toEqual([]);
    await connect({ ...a, token: a.tokens[1]! } as User, "ca2");
    const second = String((await store.query(`ACC#${a.acc}`, "DEV#")).find((d) => d.dev !== a.dev)!.dev);
    await sweepDevice(store, second);
    expect(closed).toContain("ca2");
    expect(await store.get({ pk: "CONN#ca2", sk: "-" })).toBeUndefined();
  });

  it("a revocation between the session check and the CONN writes still closes the socket (I31)", async () => {
    const a = await mkUser();
    const realIncr = store.incr.bind(store);
    store.incr = async (c) => {
      // The rate counter runs after the first check: revoke the device right there.
      await store.del({ pk: `ACC#${a.acc}`, sk: `DEV#${a.dev}` });
      await sweepDevice(store, a.dev);
      return realIncr(c);
    };
    expect((await connect(a, "racy")).statusCode).toBe(401);
    expect(await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" })).toBeUndefined();
    expect(await store.get({ pk: "CONN#racy", sk: "-" })).toBeUndefined();
  });

  it("admin disable closes every socket of the account (I31)", async () => {
    const a = await mkUser();
    const { disable } = await import("../handlers/admin.ts");
    await connect(a, "cdis");
    await disable(store, a.acc);
    expect(closed).toContain("cdis");
    expect(await store.get({ pk: `DEV#${a.dev}`, sk: "CONN" })).toBeUndefined();
  });

  it("logs carry no endpoint, token or connection id (I7)", async () => {
    const { a, b, grp } = await pair();
    await call("push/subscribe", { endpoint: EP }, b.token);
    await connect(a, "conn-secret-id");
    await send(a, grp);
    const all = logs.join("");
    for (const s of ["fcm.googleapis.com", a.token, "conn-secret-id"]) expect(all).not.toContain(s);
  });
});

describe("groups", () => {
  const grpOf = (r: Res) => String(r.body.grp);
  async function group(a: User, ...others: User[]) {
    for (const o of others) for (const t of o.tokens) await upload(o, 3, t);
    const r = await call("group/create", { accs: others.map((o) => o.acc) }, a.token);
    expect(r.status).toBe(200);
    return { room: String(r.body.room), grp: grpOf(r), r };
  }
  const rekey = (u: User, room: string, broken?: boolean) => call("group/rekey", { room, ...(broken === undefined ? {} : { broken }) }, u.token);
  /** Mark a group's Welcome as sent, as its rekeyer would. */
  const welcomed = (grp: string) => store.set({ pk: `GRP#${grp}`, sk: "META" }, { welcomed: true });

  it("needs a session, valid ids and no duplicates (I5, I6)", async () => {
    for (const r of ["group/create", "group/edit", "group/leave", "group/rekey"]) expect((await call(r, {})).status, r).toBe(401);
    const a = await mkUser();
    const b = await mkUser();
    for (const body of [{ accs: [] }, { accs: [b.acc, b.acc] }, { accs: Array.from({ length: 50 }, newId) }, { accs: [b.acc], name: "x" }])
      expect((await call("group/create", body, a.token)).status, JSON.stringify(body).slice(0, 40)).toBe(400);
    expect((await call("group/create", { accs: [newId()] }, a.token)).status).toBe(404);
    expect((await call("group/create", { accs: [a.acc] }, a.token)).status).toBe(404);
  });

  it("create: the caller gets one KeyPackage per other device and is the only admin", async () => {
    const [a, b, c] = [await mkUser(2), await mkUser(2), await mkUser()];
    await upload(a, 3, a.tokens[1]);
    const { room, grp, r } = await group(a, b, c);
    expect(r.body.created).toBe(true);
    expect((r.body.kps as { dev: string }[]).length).toBe(4); // a's second device, b's two, c's one
    expect((r.body.kps as { dev: string }[]).some((k) => k.dev === a.dev)).toBe(false);
    const d = await call("dir/group", { grp }, c.token);
    expect(d.body.room).toEqual({ id: room, admins: [a.acc] });
    expect((d.body.members as unknown[]).length).toBe(3);
    expect((await call("dir/group", { grp }, (await mkUser()).token)).status).toBe(404);
  });

  it("a message is stored once; each device gets a reference and acks only its own", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(2), await mkUser()];
    const { grp } = await group(a, b, c);
    expect((await send(a, grp, newId(), a.token, "Ym9keQ")).status).toBe(200);
    const bodies = [...store.rows.values()].filter((i) => i.pk === `GRP#${grp}` && i.sk.startsWith("M#"));
    expect(bodies.length).toBe(1);
    const refs = [...store.rows.values()].filter((i) => i.sk.startsWith("MSG#") && i.grp === grp);
    expect(refs.length).toBe(3);
    expect(refs.every((i) => i.ref === true && i.ct === undefined && i.expiresAt! > nowSec())).toBe(true);
    for (const t of [b.tokens[0]!, b.tokens[1]!, c.token]) expect((await items(t)).map((i) => i.ct)).toEqual(["Ym9keQ"]);
    const [it] = await items(c.token);
    await call("ack", { ids: [it!.id] }, c.token);
    expect(await items(c.token)).toEqual([]);
    expect((await items(b.token)).length).toBe(1);
  });

  it("the inbox reads a group body only once it fits the page", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { grp } = await group(a, b);
    // Three 100 KB bodies (Welcome-sized), written as chat/send writes them.
    for (let n = 0; n < 3; n++) {
      const id = `000000000000${n}AAAAAAAA`;
      await store.put({ pk: `GRP#${grp}`, sk: `M#${id}`, ct: "A".repeat(100_000), expiresAt: nowSec() + 999 });
      await store.put({ pk: `DEV#${b.dev}`, sk: `MSG#${id}`, grp, kind: "app", ref: true, len: 100_000, expiresAt: nowSec() + 999 });
    }
    let reads = 0;
    const get = store.get.bind(store);
    store.get = async (k) => (k.pk.startsWith("GRP#") && k.sk.startsWith("M#") && reads++, get(k));
    try {
      expect((await items(b.token)).length).toBe(2); // 256 KB holds two
      expect(reads).toBe(2);
      // An older reference without a length counts as the largest body: alone on its page.
      for (const r of [...store.rows.values()].filter((i) => i.pk === `DEV#${b.dev}`)) delete r.len;
      expect((await items(b.token)).length).toBe(1);
    } finally {
      store.get = get;
    }
  });

  it("a retried send id delivers once", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { grp } = await group(a, b);
    const mid = newId();
    const one = await send(a, grp, mid);
    expect(await send(a, grp, mid)).toEqual(one);
    expect((await items(b.token)).length).toBe(1);
  });

  it("only a Welcome may be large", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { grp } = await group(a, b);
    // About 1 KB a device: 4 KB plus 2 KB for each of the group's 2 devices.
    expect((await call("chat/send", { grp, kind: "welcome", mid: grp, ct: "A".repeat(8196) }, a.token)).status).toBe(403);
    expect((await call("chat/send", { grp, kind: "welcome", mid: grp, ct: "A".repeat(8192) }, a.token)).status).toBe(200);
    expect((await call("chat/send", { grp, kind: "app", mid: newId(), ct: "A".repeat(300_000) }, a.token)).status).toBe(400);
    expect((await items(b.token))[0]!.ct.length).toBe(8192);
    // Only the rekeyer's device, once per group id; a 1:1 Welcome stays small.
    expect((await call("chat/send", { grp, kind: "welcome", mid: grp, ct: "AAAA" }, b.token)).status).toBe(403);
    expect((await call("chat/send", { grp, kind: "welcome", mid: newId(), ct: "AAAA" }, a.token)).status).toBe(403);
    const [x, y] = [await mkUser(), await mkUser()];
    await upload(y);
    const one = String((await chat(x, y)).body.grp);
    expect((await call("chat/send", { grp: one, kind: "welcome", mid: one, ct: "A".repeat(30_000) }, x.token)).status).toBe(403);
  });

  it("remove: the removed member is out at once; the rest rekey before the next message (I5)", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b, c);
    expect((await call("group/edit", { room, add: [], remove: [c.acc], admins: [] }, b.token)).status).toBe(403);
    expect((await call("group/edit", { room, add: [], remove: [c.acc], admins: [] }, a.token)).status).toBe(200);
    expect((await send(c, grp)).status).toBe(404);
    expect((await call("dir/group", { grp }, c.token)).status).toBe(404);
    expect((await call("group/rekey", { room }, c.token)).status).toBe(404);
    const stale = await send(b, grp);
    expect([stale.status, stale.body.code]).toEqual([409, "members_changed"]);
    await upload(a);
    const nr = await rekey(b, room);
    expect(nr.body.created).toBe(true);
    expect((nr.body.members as { acc: string }[]).map((m) => m.acc).sort()).toEqual([a.acc, b.acc].sort());
    expect((nr.body.kps as { dev: string }[]).map((k) => k.dev)).toEqual([a.dev]);
    expect(await store.get({ pk: `GRP#${grp}`, sk: "META" })).toBeUndefined();
    const g2 = grpOf(nr);
    expect((await send(a, g2)).status).toBe(200);
    expect((await items(c.token)).length).toBe(0);
    expect((await send(a, grp)).status).toBe(404); // the old group is gone
  });

  it("concurrent rekeys: one wins, the other gets the winner's group", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { room } = await group(a, b);
    await upload(a);
    await upload(b);
    await devicesChanged(store, b.acc);
    const [x, y] = await Promise.all([rekey(a, room), rekey(b, room)]);
    expect([x.body.created, y.body.created].sort()).toEqual([false, true]);
    expect(grpOf(x)).toBe(grpOf(y));
    expect((await store.get({ pk: `ROOM#${room}`, sk: "-" }))!.grp).toBe(grpOf(x));
  });

  it("a member's new device makes sends ask for a rekey that includes it", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b);
    const dev = newId();
    await store.put({ pk: `ACC#${b.acc}`, sk: `DEV#${dev}`, dev, devicePk: newB32(), mlsPk: newB32(), deviceCert: sig(), credId: newId() });
    expect((await send(a, grp)).status).toBe(200); // the stamp hasn't moved yet: a send reads no device rows
    await devicesChanged(store, b.acc);
    expect((await send(a, grp)).body.code).toBe("members_changed");
    await upload(b);
    await store.put({ pk: `DEV#${dev}`, sk: "KPL", kp: kp() });
    const nr = await rekey(a, room);
    expect((nr.body.kps as { dev: string }[]).map((k) => k.dev).sort()).toEqual([b.dev, dev].sort());
  });

  it("leave: the last admin hands over, the last member deletes the room; admins promote", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b, c);
    expect((await call("group/edit", { room, add: [], remove: [], admins: [newId()] }, a.token)).status).toBe(400);
    expect((await call("group/edit", { room, add: [], remove: [], admins: [c.acc] }, a.token)).status).toBe(200);
    const r0 = await store.get({ pk: `ROOM#${room}`, sk: "-" });
    expect(r0!.admins).toEqual([a.acc, c.acc]);
    for (const u of [a, c]) expect((await call("group/leave", { room }, u.token)).status).toBe(200);
    expect((await store.get({ pk: `ROOM#${room}`, sk: "-" }))!.admins).toEqual([b.acc]);
    expect((await call("group/leave", { room }, a.token)).status).toBe(404);
    expect((await call("group/leave", { room }, b.token)).status).toBe(200);
    expect(await store.get({ pk: `ROOM#${room}`, sk: "-" })).toBeUndefined();
    expect(await store.get({ pk: `GRP#${grp}`, sk: "META" })).toBeUndefined();
    expect(await store.query(`ACC#${b.acc}`, "ROOM#")).toEqual([]);
  });

  it("a full group (100 members, 2 devices each) can send a message and its Welcome", async () => {
    const a = await mkUser(2);
    for (const t of a.tokens) await upload(a, 3, t);
    const others = [];
    for (let n = 0; n < 99; n++) others.push(await mkUser(2));
    const { room } = await group(a, ...others.slice(0, 49));
    for (const o of others.slice(49)) for (const t of o.tokens) await upload(o, 3, t);
    for (const part of [others.slice(49, 98), others.slice(98)])
      expect((await call("group/edit", { room, add: part.map((o) => o.acc), remove: [], admins: [] }, a.token)).status).toBe(200);
    const nr = await rekey(a, room);
    expect((nr.body.kps as unknown[]).length).toBe(199);
    const g2 = grpOf(nr);
    expect((await call("chat/send", { grp: g2, kind: "welcome", mid: g2, ct: "A".repeat(200_000) }, a.token)).status).toBe(200);
    expect((await send(a, g2)).status).toBe(200);
  }, 30_000);

  it("a Welcome that never comes: after 2 minutes another member may replace the group", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b, c);
    for (const u of [a, b, c]) await upload(u);
    expect((await rekey(b, room)).body.created).toBe(false); // a's group is young
    await store.set({ pk: `GRP#${grp}`, sk: "META" }, { at: nowSec() - 121 });
    const nr = await rekey(b, room);
    expect(nr.body.created).toBe(true);
    expect(await store.get({ pk: `GRP#${grp}`, sk: "META" })).toBeUndefined();
    // a welcomed group is never replaced that way
    const g2 = grpOf(nr);
    await call("chat/send", { grp: g2, kind: "welcome", mid: g2, ct: "AAAA" }, b.token);
    await store.set({ pk: `GRP#${g2}`, sk: "META" }, { at: nowSec() - 999 });
    expect((await rekey(c, room)).body.created).toBe(false);
  });

  it("no-op rekeys get the current group; a member that can't read it may replace it 3 times a day", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b, c);
    for (const u of [a, b, c]) await upload(u, 9);
    await welcomed(grp);
    for (let n = 0; n < 40; n++) expect(grpOf(await rekey(b, room))).toBe(grp); // never burns the room's budget
    expect((await rekey(b, room, false)).body.created).toBe(false);
    const outsider = await mkUser();
    expect((await rekey(outsider, room, true)).status).toBe(404);
    let g = grp;
    for (let n = 0; n < 3; n++) {
      const r = await rekey(b, room, true);
      expect(r.body.created).toBe(true);
      g = grpOf(r);
      await welcomed(g);
    }
    expect((await rekey(b, room, true)).status).toBe(429);
    expect(grpOf(await rekey(c, room))).toBe(g);
  });

  it("quiet sends ping but never push (I35)", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { grp } = await group(a, b);
    await store.set({ pk: `ACC#${b.acc}`, sk: `DEV#${b.dev}` }, { push: "https://fcm.googleapis.com/fcm/send/x" });
    expect((await call("chat/send", { grp, kind: "app", mid: newId(), ct: "AAAA", quiet: true }, a.token)).status).toBe(200);
    expect(pushes).toEqual([]);
    expect((await call("chat/send", { grp, kind: "app", mid: newId(), ct: "AAAA" }, a.token)).status).toBe(200);
    expect(pushes.length).toBe(1);
  });

  it("alone: a room with one member left can't rekey", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { room } = await group(a, b);
    await call("group/leave", { room }, b.token);
    expect((await rekey(a, room)).body.code).toBe("alone");
  });

  it("add: admins add active accounts, at most 100 members", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room } = await group(a, b);
    expect((await call("group/edit", { room, add: [newId()], remove: [], admins: [] }, a.token)).status).toBe(404);
    expect((await call("group/edit", { room, add: [c.acc], remove: [], admins: [] }, a.token)).status).toBe(200);
    expect(await store.get({ pk: `ACC#${c.acc}`, sk: `ROOM#${room}` })).toBeDefined();
    await store.set({ pk: `ROOM#${room}`, sk: "-" }, { accs: [a.acc, b.acc, c.acc, ...Array.from({ length: 97 }, newId)] });
    const d = await mkUser();
    expect((await call("group/edit", { room, add: [d.acc], remove: [], admins: [] }, a.token)).body.code).toBe("too_many");
  });

  it("account deletion leaves every group (I4)", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    const { room } = await group(a, b, c);
    await sweepAccount(store, a.acc);
    const r = await store.get({ pk: `ROOM#${room}`, sk: "-" });
    expect(r!.accs).toEqual([b.acc, c.acc]);
    expect(r!.admins).toEqual([b.acc]);
    expect(await store.query(`ACC#${a.acc}`, "ROOM#")).toEqual([]);
  });

  it("group rows expire within 30 days (I4)", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    const { room, grp } = await group(a, b);
    await send(a, grp);
    const max = nowSec() + 30 * 86_400;
    const rows = [...store.rows.values()].filter((i) => i.pk === `ROOM#${room}` || i.sk === `ROOM#${room}` || i.pk === `GRP#${grp}` || i.grp === grp);
    expect(rows.length).toBeGreaterThan(4);
    for (const i of rows) expect(i.expiresAt, `${i.pk} ${i.sk}`).toBeLessThanOrEqual(max);
  });
});

describe("directory (I54)", () => {
  const nameOf = (u: User) => "Ann " + u.handle.replace(/\d/g, "x");
  const named = async (u: User) => {
    expect((await call("name", { name: nameOf(u) }, u.token)).status).toBe(200);
    return u;
  };
  type Entry = { acc: string; handle: string; name: string; rel: string };
  const list = async (u: User) => (await call("dir/people", {}, u.token)).body.people as Entry[];

  it("401 without a session; 400 on an unknown field", async () => {
    expect((await call("dir/people", {})).status).toBe(401);
    const a = await mkUser();
    expect((await call("dir/people", { x: 1 }, a.token)).status).toBe(400);
  });

  it("lists named active accounts as exactly {acc, handle, name, rel}, without the caller", async () => {
    const [a, b, c] = [await named(await mkUser()), await named(await mkUser()), await mkUser()];
    const l = await list(a);
    expect(l).toEqual([{ acc: b.acc, handle: b.handle, name: nameOf(b), rel: "none" }]);
    expect(Object.keys(l[0]!).sort()).toEqual(["acc", "handle", "name", "rel"]);
    expect((await list(c)).map((e) => e.acc).sort()).toEqual([a.acc, b.acc].sort());
  });

  it("a stored row that fails DirEntry is left out, not the whole list", async () => {
    const [a, b, c] = [await named(await mkUser()), await named(await mkUser()), await mkUser()];
    await store.tx([{ put: { pk: "DIR", sk: `A#${c.acc}`, acc: c.acc, handle: c.handle, name: "Bob @bob" } }]);
    expect((await list(a)).map((e) => e.acc)).toEqual([b.acc]);
  });

  it("a disabled account and a deleted one are gone", async () => {
    const [a, b, c] = [await named(await mkUser()), await named(await mkUser()), await named(await mkUser())];
    const { disable } = await import("../handlers/admin.ts");
    expect(await disable(store, b.acc)).toBe(true);
    expect(await store.get({ pk: "DIR", sk: `A#${b.acc}` })).toMatchObject({ off: true }); // kept for the admin's table
    await store.tx([{ del: { pk: "DIR", sk: `A#${c.acc}` } }]); // what account/delete's tombstone tx does (accounts.test.ts runs the route)
    expect(await list(a)).toEqual([]);
  });

  it("the blocker is hidden from the blocked but still listed for the blocker; unblock restores", async () => {
    const [a, b] = [await named(await mkUser()), await named(await mkUser())];
    expect((await call("block", { acc: a.acc, on: true }, b.token)).status).toBe(200);
    expect(await list(a)).toEqual([]);
    expect((await list(b)).map((e) => e.acc)).toEqual([a.acc]);
    expect((await call("block", { acc: a.acc, on: false }, b.token)).status).toBe(200);
    expect((await list(a)).map((e) => e.acc)).toEqual([b.acc]);
    expect(await store.query(`ACC#${a.acc}`, "BY#")).toEqual([]);
  });

  it("dir/handle is 404 for a blocker, 200 again after unblock", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    expect((await call("dir/handle", { handle: b.handle }, a.token)).status).toBe(200);
    await call("block", { acc: a.acc, on: true }, b.token);
    expect((await call("dir/handle", { handle: b.handle }, a.token)).status).toBe(404);
    await call("block", { acc: a.acc, on: false }, b.token);
    expect((await call("dir/handle", { handle: b.handle }, a.token)).status).toBe(200);
  });

  it("sweepAccount leaves no BY# row the account made or received", async () => {
    const [a, b, c] = [await mkUser(), await mkUser(), await mkUser()];
    await call("block", { acc: b.acc, on: true }, a.token); // a made: BLK# a/b, BY# b/a
    await call("block", { acc: a.acc, on: true }, c.token); // a received: BY# a/c
    await sweepAccount(store, a.acc);
    expect([...store.rows.values()].filter((r) => r.sk.startsWith("BY#"))).toEqual([]);
  });
});

describe("people and message requests", () => {
  const open = async (a: User, b: User) => String((await call("chat/create", { peer: b.acc, restart: false }, a.token)).body.grp);
  const rel = async (u: User, of: User) => ((await call("dir/people", {}, u.token)).body.people as { acc: string; rel: string }[]).find((p) => p.acc === of.acc)?.rel;
  const loud = (u: User, grp: string, extra: object = {}, mid = newId()) => call("chat/send", { grp, kind: "app", mid, ct: "Y2lwaGVy", ...extra }, u.token);
  async function two() {
    const [a, b] = [await mkUser(), await mkUser()];
    for (const u of [a, b]) {
      await upload(u, 10);
      await call("name", { name: "Ann" }, u.token);
    }
    return { a, b, grp: await open(a, b) };
  }

  it("the list needs a session, leaves out yourself, and disabled and deleted accounts", async () => {
    expect((await call("dir/people", {})).status).toBe(401);
    const { a, b } = await two();
    expect(await rel(a, b)).toBe("none");
    expect(await rel(a, a)).toBeUndefined();
    const { disable } = await import("../handlers/admin.ts");
    await disable(store, b.acc);
    expect(await rel(a, b)).toBeUndefined();
    expect(Object.keys((await call("dir/people", {}, a.token)).body)).toEqual(["people"]);
  });
  it("the first message goes through, the second waits until the other accepts", async () => {
    const { a, b, grp } = await two();
    const mid = newId();
    expect((await loud(a, grp, {}, mid)).status).toBe(200);
    expect((await loud(a, grp, {}, mid)).status).toBe(200); // a retry of the first one is not a second one
    expect([await rel(a, b), await rel(b, a)]).toEqual(["sent", "received"]);
    expect((await loud(a, grp)).body.code).toBe("request_pending");
    expect((await call("friend/accept", { acc: b.acc }, a.token)).status).toBe(404); // the sender can't accept for them
    expect((await call("friend/accept", { acc: a.acc }, b.token)).status).toBe(200);
    expect([await rel(a, b), await rel(b, a)]).toEqual(["friend", "friend"]);
    expect((await loud(a, grp)).status).toBe(200);
    expect(await items(b.token)).toHaveLength(2);
  });
  it("answering accepts; a delivery receipt does not", async () => {
    const { a, b, grp } = await two();
    await loud(a, grp);
    expect((await loud(b, grp, { quiet: true })).status).toBe(200);
    expect((await loud(a, grp)).status).toBe(409);
    expect((await loud(b, grp)).status).toBe(200);
    expect((await loud(a, grp)).status).toBe(200);
  });
  it("nothing gets around the wait: quiet sends, rings, call signals or a new group for the chat", async () => {
    const { a, b, grp } = await two();
    for (const x of [{ quiet: true }, { ring: true }, { to: [b.dev] }]) expect((await loud(a, grp, x)).body.code, JSON.stringify(x)).toBe("request_pending");
    await loud(a, grp);
    for (const x of [{}, { quiet: true }, { to: [b.dev] }]) expect((await loud(a, grp, x)).body.code, JSON.stringify(x)).toBe("request_pending");
    const again = String((await call("chat/create", { peer: b.acc, restart: true }, a.token)).body.grp);
    expect((await loud(a, again)).body.code).toBe("request_pending");
  });
  it("the send limit for everyone together holds, whoever sends", async () => {
    const { a, grp } = await two();
    const row = { pk: "RL#sendkb#all", expiresAt: nowSec() + 120, n: 150 };
    for (const m of [0, 1]) await store.put({ ...row, sk: String(Math.floor(nowSec() / 60) + m) });
    expect((await loud(a, grp)).status).toBe(429);
  });
  it("a Welcome is no way around the wait: one per group, and it pushes nothing (I55)", async () => {
    const { a, b, grp } = await two();
    await call("push/subscribe", { endpoint: "https://fcm.googleapis.com/fcm/send/w" }, b.token);
    const welcome = (mid: string) => call("chat/send", { grp, kind: "welcome", mid, ct: "AAAA" }, a.token);
    expect((await welcome(grp)).status).toBe(200);
    expect(pushes).toEqual([]);
    await loud(a, grp);
    expect(pushes).toHaveLength(1);
    expect((await welcome(newId())).status).toBe(403);
    expect((await welcome(grp)).status).toBe(200); // a retry of the same one
    expect(await items(b.token)).toHaveLength(2);
  });
  it("whoever was asked can't reach the sender's devices without answering: `to` waits, a ring accepts", async () => {
    const { a, b, grp } = await two();
    await loud(a, grp);
    expect((await loud(b, grp, { to: [a.dev] })).body.code).toBe("request_pending");
    expect(await rel(b, a)).toBe("received");
    expect((await loud(b, grp, { ring: true })).status).toBe(200);
    expect(await rel(b, a)).toBe("friend");
  });
  it("the list has its own limit and leaves the others' budget alone", async () => {
    const { a, b } = await two();
    let last = 200;
    for (let n = 0; n < 91; n++) last = (await call("dir/people", {}, a.token)).status;
    expect(last).toBe(429);
    expect((await call("block", { acc: b.acc, on: true }, a.token)).status).toBe(200);
  });
  it("a deletion during `me` can't leave a directory row behind (I54)", async () => {
    const { ensureListed } = await import("./chat.ts");
    const a = await mkUser();
    const p = (await store.get({ pk: `ACC#${a.acc}`, sk: "PROFILE" }))!;
    await store.set({ pk: `ACC#${a.acc}`, sk: "PROFILE" }, { status: "deleted" });
    await store.del({ pk: "DIR", sk: `A#${a.acc}` });
    await ensureListed(store, p, a.acc);
    expect(await store.get({ pk: "DIR", sk: `A#${a.acc}` })).toBeUndefined();
  });
  it("a chat from before requests keeps working, also after a restart", async () => {
    const { a, b, grp } = await two();
    await store.set({ pk: `GRP#${grp}`, sk: "META" }, { fr: null });
    for (let i = 0; i < 2; i++) expect((await loud(a, grp)).status).toBe(200);
    const again = String((await call("chat/create", { peer: b.acc, restart: true }, a.token)).body.grp);
    for (let i = 0; i < 2; i++) expect((await loud(a, again)).status).toBe(200);
  });
  it("a request from someone you blocked doesn't show; deleting an account removes both sides", async () => {
    const { a, b, grp } = await two();
    await call("block", { acc: a.acc, on: true }, b.token);
    expect((await loud(a, grp)).status).toBe(200);
    expect(await rel(b, a)).toBe("none");
    expect(await items(b.token)).toEqual([]);
    await sweepAccount(store, a.acc);
    expect(await store.query(`ACC#${b.acc}`, "FR#")).toEqual([]);
  });
});

describe("block", () => {
  it("needs a session and a valid id; not yourself", async () => {
    expect((await call("block", {})).status).toBe(401);
    const a = await mkUser();
    for (const body of [{ acc: "x", on: true }, { acc: newId() }, { acc: newId(), on: true, why: 1 }]) expect((await call("block", body, a.token)).status).toBe(400);
    expect((await call("block", { acc: a.acc, on: true }, a.token)).status).toBe(400);
  });

  it("at most 200 blocks per account (the rows have no TTL)", async () => {
    const a = await mkUser();
    for (let n = 0; n < 200; n++) await store.put({ pk: `ACC#${a.acc}`, sk: `BLK#${newId()}` });
    expect((await call("block", { acc: newId(), on: true }, a.token)).body.code).toBe("too_many");
    expect((await call("block", { acc: newId(), on: false }, a.token)).status).toBe(200);
  });

  it("a blocker gets no 1:1 messages, new chats or group invites from the blocked account; unblock undoes it", async () => {
    const [a, b] = [await mkUser(), await mkUser(2)];
    for (const t of b.tokens) await upload(b, 3, t);
    await upload(a);
    const grp = String((await chat(a, b)).body.grp);
    expect((await call("block", { acc: a.acc, on: true }, b.token)).status).toBe(200);
    expect((await send(a, grp)).status).toBe(200); // looks delivered
    expect(await items(b.token)).toEqual([]);
    expect((await send(b, grp, newId(), b.tokens[1])).status).toBe(200); // b still reaches a, and b's other device
    expect((await items(a.token)).length).toBe(1);
    expect((await items(b.token)).length).toBe(1);
    expect((await chat(a, b, true)).status).toBe(404);
    expect((await call("group/create", { accs: [b.acc] }, a.token)).status).toBe(404);
    const c = await mkUser();
    await upload(c);
    const room = String((await call("group/create", { accs: [c.acc] }, a.token)).body.room);
    expect((await call("group/edit", { room, add: [b.acc], remove: [], admins: [] }, a.token)).status).toBe(404);
    expect((await call("block", { acc: a.acc, on: false }, b.token)).status).toBe(200);
    expect((await call("group/edit", { room, add: [b.acc], remove: [], admins: [] }, a.token)).status).toBe(200);
    await sweepAccount(store, b.acc);
    expect(await store.query(`ACC#${b.acc}`, "BLK#")).toEqual([]);
  });

  it("rekey replies carry the admins", async () => {
    const [a, b] = [await mkUser(), await mkUser()];
    await upload(b);
    const r = await call("group/create", { accs: [b.acc] }, a.token);
    expect(r.body.admins).toEqual([a.acc]);
  });
});

describe("call signaling and ring pushes (I45, I46)", () => {
  const EP = "https://fcm.googleapis.com/fcm/send/ring1";
  const sendX = (u: User, grp: string, extra: object, token = u.token) => call("chat/send", { grp, kind: "app", mid: newId(), ct: "Y2lwaGVy", ...extra }, token);
  const devsOf = async (u: User) => [...store.rows.values()].filter((r) => r.pk === `ACC#${u.acc}` && r.sk.startsWith("DEV#")).map((r) => String(r.dev));
  async function pair(bDevices = 1) {
    const a = await mkUser();
    const b = await mkUser(bDevices);
    for (const t of b.tokens) await upload(b, 3, t);
    return { a, b, grp: String((await chat(a, b)).body.grp) };
  }
  /** A subscription's keys, and a decrypter for what the server sends it (RFC 8291, the browser's side). */
  async function uaKeys() {
    const { createECDH, createDecipheriv, hkdfSync, randomBytes } = await import("node:crypto");
    const ua = createECDH("prime256v1");
    ua.generateKeys();
    const auth = randomBytes(16);
    const open = (body: Buffer) => {
      const salt = body.subarray(0, 16);
      const as = body.subarray(21, 21 + body[20]!);
      const shared = ua.computeSecret(as);
      const ikm = Buffer.from(hkdfSync("sha256", shared, auth, Buffer.concat([Buffer.from("WebPush: info\0"), ua.getPublicKey(), as]), 32));
      const cek = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
      const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
      const ct = body.subarray(21 + body[20]!);
      const d = createDecipheriv("aes-128-gcm", cek, nonce);
      d.setAuthTag(ct.subarray(ct.length - 16));
      const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
      let end = pt.length - 1;
      while (end > 0 && pt[end] === 0) end--; // padding, then the last-record delimiter 0x02 (RFC 8188)
      expect(pt[end]).toBe(2);
      return pt.subarray(0, end).toString();
    };
    return { sub: { endpoint: EP, p256dh: ua.getPublicKey().toString("base64url"), auth: auth.toString("base64url") }, open };
  }

  it("a ring pushes the encrypted constant {\"t\":\"call\"} with TTL 45; mail pushes stay empty", async () => {
    const { a, b, grp } = await pair();
    const k = await uaKeys();
    expect((await call("push/subscribe", k.sub, b.token)).status).toBe(200);
    expect((await sendX(a, grp, { ring: true })).status).toBe(200);
    expect(pushes.length).toBe(1);
    const p = pushes[0]!;
    expect(Object.keys(p.headers).sort()).toEqual(["Authorization", "Content-Encoding", "Content-Type", "TTL", "Urgency"]);
    expect([p.headers.TTL, p.headers["Content-Encoding"]]).toEqual(["45", "aes128gcm"]);
    expect(k.open(p.body!)).toBe('{"t":"call"}');
    await store.del({ pk: `DEV#${b.dev}`, sk: "PUSHED" });
    await send(a, grp);
    expect(pushes[1]!.body).toBeUndefined();
    expect(Object.keys(pushes[1]!.headers).sort()).toEqual(["Authorization", "TTL", "Urgency"]);
    expect(logs.join("")).not.toContain(k.sub.p256dh);
  });

  it("bad push keys are refused at subscribe; without keys a ring is an empty push", async () => {
    const { a, b, grp } = await pair();
    expect((await call("push/subscribe", { endpoint: EP, p256dh: "B" + "x".repeat(85), auth: "a".repeat(22) }, b.token)).status).toBe(400);
    expect((await call("push/subscribe", { endpoint: EP, p256dh: "C" + "x".repeat(86), auth: "a".repeat(22) }, b.token)).status).toBe(400);
    await call("push/subscribe", { endpoint: EP }, b.token);
    await sendX(a, grp, { ring: true });
    expect([pushes.length, pushes[0]!.body, pushes[0]!.headers.TTL]).toEqual([1, undefined, "45"]);
  });

  it("rings are limited per chat (30 s) and per account; ring and to together are refused", async () => {
    const { a, grp } = await pair();
    expect((await sendX(a, grp, { ring: true })).status).toBe(200);
    expect((await sendX(a, grp, { ring: true })).status).toBe(429);
    expect((await sendX(a, grp, { ring: true, to: [newId()] })).status).toBe(400);
    expect((await sendX(a, grp, {})).status).toBe(200); // ordinary sends are unaffected
  });

  it("`to` sends have hourly and daily caps of their own (I45)", async () => {
    const { a, b, grp } = await pair(2);
    const [, b2] = await devsOf(b);
    const hour = String(Math.floor(Date.now() / 1000 / 3600));
    await store.put({ pk: `RL#callkbh#${a.acc}`, sk: hour, n: 1200 });
    expect((await sendX(a, grp, { to: [b2] })).status).toBe(429);
    expect((await sendX(a, grp, {})).status).toBe(200); // the chat's own budget is untouched
    await store.del({ pk: `RL#callkbh#${a.acc}`, sk: hour });
    await store.put({ pk: `RL#callkbd#${a.acc}`, sk: String(Math.floor(Date.now() / 1000 / 86_400)), n: 3000 });
    expect((await sendX(a, grp, { to: [b2] })).status).toBe(429);
  });

  it("the per-chat ring window is per account: one member's rings don't block another's", async () => {
    const a = await mkUser();
    const b = await mkUser();
    await upload(b);
    const grp = String((await call("group/create", { accs: [b.acc] }, a.token)).body.grp);
    expect((await sendX(a, grp, { ring: true })).status).toBe(200);
    expect((await sendX(a, grp, { ring: true })).status).toBe(429);
    await upload(a);
    expect((await sendX(b, grp, { ring: true })).status).toBe(200);
  });

  it("a ring never pushes to an account that blocks the ringer, in a group too", async () => {
    const a = await mkUser();
    const b = await mkUser();
    const d = await mkUser();
    for (const u of [b, d]) await upload(u);
    const r = await call("group/create", { accs: [b.acc, d.acc] }, a.token);
    const grp = String(r.body.grp);
    for (const u of [b, d]) await call("push/subscribe", { endpoint: `https://fcm.googleapis.com/fcm/send/${u.handle}` }, u.token);
    await store.put({ pk: `ACC#${b.acc}`, sk: `BLK#${a.acc}` });
    expect((await sendX(a, grp, { ring: true })).status).toBe(200);
    expect(pushes.map((p) => p.url)).toEqual([`https://fcm.googleapis.com/fcm/send/${d.handle}`]);
  });

  it("`to` delivers to those devices only, quietly, and refuses devices outside the chat and the sender's own", async () => {
    const { a, b, grp } = await pair(2);
    const [b1, b2] = await devsOf(b);
    await call("push/subscribe", { endpoint: EP }, b.tokens[1]);
    expect((await sendX(a, grp, { to: [b2] })).status).toBe(200);
    expect((await items(b.tokens[0]!)).length).toBe(0);
    expect((await items(b.tokens[1]!)).length).toBe(1);
    expect(pushes).toEqual([]); // quiet
    expect((await sendX(a, grp, { to: [newId()] })).status).toBe(409);
    expect((await sendX(a, grp, { to: [a.dev] })).status).toBe(409);
    expect((await sendX(a, grp, { to: [b1, b2, b1, b2] })).status).toBe(400);
  });
});
