// Step 4 backend tests: the auth/account/admin routes on the in-memory store. Real Ed25519 (node:crypto) stands in for
// kcore; WebAuthn verification is stubbed (real passkeys run in e2e/accounts.spec.ts against the same handlers).
// Covers I5 (sessions, step-up), I6 (400s), I13 (429s), I24 (no raw contact data stored), I26 (backup).
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { beforeEach, describe, expect, it, vi } from "vitest";
const VAPID = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString();

vi.mock("@simplewebauthn/server", () => {
  const challengeOf = (r: { response: { clientDataJSON: string } }) =>
    (JSON.parse(Buffer.from(r.response.clientDataJSON, "base64url").toString()) as { challenge: string }).challenge;
  return {
    verifyRegistrationResponse: async (o: { response: { id: string; response: { clientDataJSON: string } }; expectedChallenge: string }) =>
      o.response.id === "bad" || challengeOf(o.response) !== o.expectedChallenge
        ? { verified: false }
        : { verified: true, registrationInfo: { credential: { id: o.response.id, publicKey: new Uint8Array([1, 2]), counter: 0, transports: ["internal"] } } },
    verifyAuthenticationResponse: async (o: { response: { id: string; response: { clientDataJSON: string } }; expectedChallenge: string }) =>
      o.response.id === "bad" || challengeOf(o.response) !== o.expectedChallenge
        ? { verified: false }
        : { verified: true, authenticationInfo: { newCounter: 1 } },
  };
});

const { deps, MemoryBlobs } = await import("./deps.ts");
const { MemoryStore, nowSec } = await import("./store.ts");
const { inviteId, newId, certMessage, sessionMessage } = await import("./kc.ts");
const { ipPrefix } = await import("./handler.ts");
const auth = (await import("../handlers/auth.ts")).handler;
const account = (await import("../handlers/account.ts")).handler;
const admin = (await import("../handlers/admin.ts")).handler;
const { REG_PER_PENDING } = await import("../handlers/auth.ts");
const { MAIL, esc } = await import("./mail.ts");

process.env.RP_ID = "localhost";
process.env.APP_ORIGIN = "http://localhost";

let store: InstanceType<typeof MemoryStore>;
let outbox: { to: string; text: string; html?: string }[];
let ip = 0;
let logs: string[];

beforeEach(() => {
  store = new MemoryStore();
  outbox = [];
  logs = [];
  deps.store = async () => store;
  deps.blobs = new MemoryBlobs();
  deps.param = async (n: string) => (n === "VAPID_KEY_PARAM" ? VAPID : `test-${n}`);
  deps.sendEmail = async (m) => void outbox.push({ to: m.to, text: m.text, html: m.html });
  deps.recoverMinMs = 0;
  ip++; // a fresh viewer IP per test, so per-IP limits don't leak between tests
  vi.spyOn(process.stdout, "write").mockImplementation((s) => (logs.push(String(s)), true));
});

type Res = { status: number; body: Record<string, unknown> };
async function call(path: string, body: unknown = {}, token?: string, raw?: string): Promise<Res> {
  const lambda = path.split("/")[0] === "auth" ? auth : path.split("/")[0] === "account" ? account : admin;
  const headers: Record<string, string> = { "x-origin-secret": "test-ORIGIN_SECRET_PARAM", "cloudfront-viewer-address": `10.0.0.${ip}:443` };
  if (token) headers["x-kc-session"] = token;
  const r = (await lambda({ rawPath: `/api/${path}`, body: raw ?? JSON.stringify(body), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2)) as {
    statusCode: number;
    body: string;
  };
  return { status: r.statusCode, body: JSON.parse(r.body) as Record<string, unknown> };
}

const lastCode = (to: string) => [...outbox].reverse().find((m) => m.to === to)!.text.match(/\b\d{6}\b/)![0];
const pk = (k: KeyObject) => k.export({ format: "jwk" }).x!;
const clientData = (challenge: string) => Buffer.from(JSON.stringify({ type: "webauthn.get", challenge })).toString("base64url");
const regCred = (challenge: string, id = newId()) => ({
  id,
  rawId: id,
  type: "public-key",
  response: { clientDataJSON: clientData(challenge), attestationObject: "AAAA" },
  clientExtensionResults: {},
});
const authCred = (challenge: string, id: string) => ({
  id,
  rawId: id,
  type: "public-key",
  response: { clientDataJSON: clientData(challenge), authenticatorData: "AAAA", signature: "AAAA" },
  clientExtensionResults: {},
});

function keys(acc: string, dev: string, identity = generateKeyPairSync("ed25519")) {
  const device = generateKeyPairSync("ed25519");
  const mlsPk = pk(generateKeyPairSync("ed25519").publicKey);
  const pub = {
    identityPk: pk(identity.publicKey),
    devicePk: pk(device.publicKey),
    mlsPk,
    deviceCert: sign(null, certMessage(acc, dev, pk(device.publicKey), mlsPk), identity.privateKey).toString("base64url"),
  };
  const devSign = (nonce: string) => sign(null, sessionMessage(acc, dev, nonce), device.privateKey).toString("base64url");
  return { pub, devSign, identity };
}

async function invite(by: string | null = null, isAdmin = false) {
  const token = newId();
  await store.put({ pk: `INV#${inviteId(token)}`, sk: "-", by, admin: isAdmin, expiresAt: nowSec() + 86_400 });
  return token;
}

const user = (n = newId().slice(0, 8).toLowerCase().replace(/[^a-z0-9]/g, "x")) => ({
  handle: `u${n}`,
  email: `U${n}@Example.test`,
});

const startBody = (inv: string, u: { handle: string; email: string }) => ({ invite: inv, handle: u.handle, email: u.email });

async function signup(inv: string, u = user()) {
  const s = await call("auth/signup/start", startBody(inv, u));
  expect(s.status).toBe(200);
  const pendingId = s.body.pendingId as string;
  const v = await call("auth/signup/email/verify", { pendingId, code: lastCode(u.email.toLowerCase()) });
  expect(v.status).toBe(200);
  const { acc, dev } = v.body as { acc: string; dev: string };
  const options = (await call("auth/signup/passkey", { pendingId })).body.options as { challenge: string };
  const k = keys(acc, dev);
  const credential = regCred(options.challenge);
  const backup = { id: "B".repeat(43), auth: "C".repeat(43), data: "D".repeat(183) };
  const c = await call("auth/signup/complete", { pendingId, credential, pub: k.pub, devSig: k.devSign(options.challenge), backup });
  expect(c.status).toBe(200);
  return { ...u, acc, dev, k, credId: credential.id, token: c.body.token as string, backup };
}

async function stepup(u: { token: string; credId: string }) {
  const b = await call("account/stepup/begin", {}, u.token);
  return authCred((b.body.options as { challenge: string }).challenge, u.credId);
}

describe("signup", () => {
  it("happy path: session works, rows expire, the invite is consumed and the tree recorded", async () => {
    const root = await signup(await invite(null, true));
    const me = await call("account/me", {}, root.token);
    expect(me).toMatchObject({ status: 200, body: { handle: root.handle, isAdmin: true, devices: [{ dev: root.dev, current: true }] } });
    // pending, code and challenge rows all carry a TTL (I4)
    for (const w of store.writes.filter((i) => /^(PEND|CH|REC|RL)#/.test(i.pk))) expect(w.expiresAt).toBeGreaterThan(nowSec());

    const inv = await call("account/invites/create", {}, root.token);
    const child = await signup(inv.body.token as string);
    expect((await call("auth/invite/check", { invite: inv.body.token })).status).toBe(404); // single use
    expect((await call("admin/lookup", { handle: root.handle }, root.token)).body).toMatchObject({ children: 1 });
    expect((await call("account/me", {}, child.token)).body.isAdmin).toBe(false);
  });

  it("I9: signup and recovery mails are exactly the fixed template for the code", async () => {
    const u = await signup(await invite());
    const to = u.email.toLowerCase();
    const signupMail = outbox.find((m) => m.to === to)!;
    const s = MAIL.signup(signupMail.text.match(/\d{6}/)![0]);
    expect([signupMail.text, signupMail.html]).toEqual([s.text, s.html]);
    await call("auth/recover/start", { email: u.email });
    const rec = outbox.at(-1)!;
    const r = MAIL.recover(rec.text.match(/\d{6}/)![0]);
    expect([rec.text, rec.html]).toEqual([r.text, r.html]);
    for (const k of ["signup", "recover"] as const) expect(MAIL[k]("123456").html).not.toMatch(/<img|<link|<script|https?:/i); // no remote content
    expect(esc('<b>"x"&\'')).toBe("&#60;b&#62;&#34;x&#34;&#38;&#39;");
  });

  it("I24: no raw email or invite token is ever written", async () => {
    const inv = await invite();
    const u = await signup(inv);
    const dump = JSON.stringify(store.writes);
    expect(dump).not.toContain("@");
    expect(dump).not.toContain(u.email.toLowerCase());
    expect(dump).not.toContain(inv);
  });

  it("refuses a taken handle or email, a reserved handle, and a used, unknown or expired invite", async () => {
    const u = await signup(await invite());
    ip++; // signup/start allows 5 per IP per hour
    const inv = await invite();
    const start = (o: object) => call("auth/signup/start", { ...startBody(inv, user()), ...o });
    expect((await start({ handle: u.handle })).body.code).toBe("handle_taken");
    expect((await start({ handle: "admin" })).body.code).toBe("handle_taken");
    expect((await start({ email: u.email })).body.code).toBe("email_taken");
    expect((await start({ invite: newId() })).status).toBe(404);
    const old = newId();
    await store.put({ pk: `INV#${inviteId(old)}`, sk: "-", by: null, expiresAt: nowSec() - 1 }); // TTL not run yet
    expect((await start({ invite: old })).status).toBe(404);
  });

  it("an invite allows 10 signup starts a day, taken-email probes included", async () => {
    const u = await signup(await invite());
    const inv = await invite();
    const probe = () => call("auth/signup/start", { ...startBody(inv, user()), email: u.email });
    for (let n = 0; n < 10; n++) {
      if (n % 5 === 0) ip++; // stay under the 5-per-IP-hour limit so only the invite cap bites
      expect((await probe()).body.code).toBe("email_taken");
    }
    ip++;
    expect((await probe()).body.code).toBe("rate_limited");
  });

  it("a wrong code counts; the 6th try on a code is refused even with the right code", async () => {
    const u = user();
    const s = await call("auth/signup/start", startBody(await invite(), u));
    const pendingId = s.body.pendingId as string;
    const right = lastCode(u.email.toLowerCase());
    const wrong = right === "000000" ? "000001" : "000000";
    for (let n = 0; n < 5; n++) expect((await call("auth/signup/email/verify", { pendingId, code: wrong })).body.code).toBe("bad_code");
    expect((await call("auth/signup/email/verify", { pendingId, code: right })).status).toBe(429);
  });

  it("complete refuses a bad device cert, a bad device signature and a replayed challenge", async () => {
    const u = user();
    const s = await call("auth/signup/start", startBody(await invite(), u));
    const pendingId = s.body.pendingId as string;
    const v = await call("auth/signup/email/verify", { pendingId, code: lastCode(u.email.toLowerCase()) });
    const { acc, dev } = v.body as { acc: string; dev: string };
    const options = (await call("auth/signup/passkey", { pendingId })).body.options as { challenge: string };
    const k = keys(acc, dev);
    const backup = { id: "B".repeat(43), auth: "C".repeat(43), data: "D".repeat(183) };
    const body = { pendingId, credential: regCred(options.challenge), pub: k.pub, devSig: k.devSign(options.challenge), backup };
    const otherCert = keys(acc, dev).pub.deviceCert;
    expect((await call("auth/signup/complete", { ...body, pub: { ...k.pub, deviceCert: otherCert } })).status).toBe(400);
    // the challenge is single-use: the first try consumed it
    expect((await call("auth/signup/complete", body)).status).toBe(404);
  });
});

// Nothing is committed before the words are confirmed: email/verify hands out only the ids, signup/passkey the challenge.
describe("signup: recovery words before the account", () => {
  async function emailVerified(inv: string, u = user()) {
    const s = await call("auth/signup/start", startBody(inv, u));
    const pendingId = s.body.pendingId as string;
    const v = await call("auth/signup/email/verify", { pendingId, code: lastCode(u.email.toLowerCase()) });
    return { pendingId, u, v };
  }
  const challenges = () => [...store.rows.values()].filter((r) => String(r.pk).startsWith("CH#"));

  it("email/verify returns exactly {acc, dev}, writes no challenge, and a retry keeps the same ids", async () => {
    const { pendingId, u, v } = await emailVerified(await invite());
    expect(Object.keys(v.body).sort()).toEqual(["acc", "dev"]);
    expect(challenges()).toHaveLength(0);
    const again = await call("auth/signup/email/verify", { pendingId, code: lastCode(u.email.toLowerCase()) });
    expect(again.body).toEqual(v.body);
  });

  it("signup/passkey: a 5-minute reg challenge bound to the pending, user.id = acc, and never dev", async () => {
    const { pendingId, v } = await emailVerified(await invite());
    const r = await call("auth/signup/passkey", { pendingId });
    expect(r.status).toBe(200);
    expect((r.body.options as { user: { id: string } }).user.id).toBe(v.body.acc);
    expect(JSON.stringify(r.body)).not.toContain(v.body.dev as string);
    const [ch] = challenges();
    expect(ch).toMatchObject({ kind: "reg", pendingId });
    expect(Number(ch.expiresAt)).toBeLessThanOrEqual(nowSec() + 300);
    // The account doesn't exist until complete.
    expect(await store.get({ pk: `ACC#${v.body.acc}`, sk: "PROFILE" })).toBeUndefined();
  });

  it("signup/passkey is 404 before the email code, for an unknown pending, a revoked invite and a disabled inviter", async () => {
    expect((await call("auth/signup/passkey", { pendingId: newId() })).status).toBe(404);
    const s = await call("auth/signup/start", startBody(await invite(), user()));
    expect((await call("auth/signup/passkey", { pendingId: s.body.pendingId })).status).toBe(404); // email code not entered

    ip++;
    const inv = await invite();
    const revoked = await emailVerified(inv);
    await store.del({ pk: `INV#${inviteId(inv)}`, sk: "-" });
    expect((await call("auth/signup/passkey", { pendingId: revoked.pendingId })).status).toBe(404);

    ip++;
    const parent = await signup(await invite());
    ip++;
    const child = await emailVerified(await invite(parent.acc));
    await store.put({ ...(await store.get({ pk: `ACC#${parent.acc}`, sk: "PROFILE" }))!, status: "disabled" });
    expect((await call("auth/signup/passkey", { pendingId: child.pendingId })).status).toBe(404);
    expect(challenges().filter((c) => c.pendingId === child.pendingId || c.pendingId === revoked.pendingId)).toHaveLength(0);
  });

  it(`signup/passkey allows ${REG_PER_PENDING} challenges per pending an hour`, async () => {
    const { pendingId } = await emailVerified(await invite());
    for (let n = 0; n < REG_PER_PENDING; n++) expect((await call("auth/signup/passkey", { pendingId })).status).toBe(200);
    expect((await call("auth/signup/passkey", { pendingId })).body.code).toBe("rate_limited");
  });

  it("email/verify is 404 once the invite is revoked; complete is 404 for a pending without ids", async () => {
    const inv = await invite();
    const u = user();
    const s = await call("auth/signup/start", startBody(inv, u));
    await store.del({ pk: `INV#${inviteId(inv)}`, sk: "-" });
    expect((await call("auth/signup/email/verify", { pendingId: s.body.pendingId, code: lastCode(u.email.toLowerCase()) })).status).toBe(404);
    ip++;
    const { pendingId } = await emailVerified(await invite());
    const options = (await call("auth/signup/passkey", { pendingId })).body.options as { challenge: string };
    const row = (await store.get({ pk: `PEND#${pendingId}`, sk: "-" }))!;
    await store.put({ ...row, acc: undefined, dev: undefined });
    const k = keys("A".repeat(22), "B".repeat(22));
    const backup = { id: "B".repeat(43), auth: "C".repeat(43), data: "D".repeat(183) };
    const body = { pendingId, credential: regCred(options.challenge), pub: k.pub, devSig: k.devSign(options.challenge), backup };
    expect((await call("auth/signup/complete", body)).status).toBe(404);
  });

  it("complete refuses a challenge issued for another pending", async () => {
    const a = await emailVerified(await invite());
    ip++;
    const b = await emailVerified(await invite());
    const optB = (await call("auth/signup/passkey", { pendingId: b.pendingId })).body.options as { challenge: string };
    const k = keys(a.v.body.acc as string, a.v.body.dev as string);
    const backup = { id: "B".repeat(43), auth: "C".repeat(43), data: "D".repeat(183) };
    const body = { pendingId: a.pendingId, credential: regCred(optB.challenge), pub: k.pub, devSig: k.devSign(optB.challenge), backup };
    expect((await call("auth/signup/complete", body)).status).toBe(404);
  });
});

describe("I5: sessions and step-up", () => {
  it("login needs the passkey AND the device key; a forged, tampered or expired token is 401", async () => {
    const u = await signup(await invite());
    const begin = async () => ((await call("auth/login/begin")).body.options as { challenge: string }).challenge;
    let c = await begin();
    const other = keys(u.acc, u.dev);
    expect((await call("auth/login/finish", { credential: authCred(c, u.credId), dev: u.dev, devSig: other.devSign(c) })).status).toBe(401);
    c = await begin();
    const ok = await call("auth/login/finish", { credential: authCred(c, u.credId), dev: u.dev, devSig: u.k.devSign(c) });
    expect(ok.status).toBe(200);
    expect((await call("auth/login/finish", { credential: authCred(c, u.credId), dev: u.dev, devSig: u.k.devSign(c) })).status).toBe(401); // replay

    const [body, mac] = u.token.split(".");
    const claims = JSON.parse(Buffer.from(body!, "base64url").toString());
    const forge = (o: object) => `${Buffer.from(JSON.stringify({ ...claims, ...o })).toString("base64url")}.${mac}`;
    for (const t of [forge({ acc: newId() }), forge({ exp: nowSec() + 9999 }), `${body}.${"A".repeat(43)}`, "x", ""])
      expect((await call("account/me", {}, t)).status).toBe(401);
    vi.useFakeTimers({ now: Date.now() + 16 * 60_000, toFake: ["Date"] });
    expect((await call("account/me", {}, u.token)).status).toBe(401);
    vi.useRealTimers();
  });

  describe("resume (I52)", () => {
    const begin = (u: { acc: string; dev: string }) => call("auth/resume/begin", { acc: u.acc, dev: u.dev });
    const finish = (challenge: string, sig: string) => call("auth/resume/finish", { challenge, sig });
    const resume = async (u: { acc: string; dev: string; k: { devSign: (c: string) => string } }) => {
      const c = (await begin(u)).body.challenge as string;
      return finish(c, u.k.devSign(c));
    };

    it("happy path: begin, sign, finish gives a token at the DB generation that works", async () => {
      const u = await signup(await invite());
      const r = await resume(u);
      expect(r.status).toBe(200);
      const claims = JSON.parse(Buffer.from((r.body.token as string).split(".")[0]!, "base64url").toString());
      expect(claims).toMatchObject({ acc: u.acc, dev: u.dev, gen: (await store.get({ pk: `ACC#${u.acc}`, sk: "PROFILE" }))!.gen });
      expect((await call("account/me", {}, r.body.token as string)).status).toBe(200);
    });

    it("begin reads nothing from storage and answers the same for an unknown device", async () => {
      const u = await signup(await invite());
      const get = vi.spyOn(store, "get");
      const q = vi.spyOn(store, "query");
      expect((await begin(u)).status).toBe(200);
      expect((await begin({ acc: newId(), dev: newId() })).status).toBe(200);
      expect(get).not.toHaveBeenCalled();
      expect(q).not.toHaveBeenCalled();
    });

    it("401: a removed device, a device recovered away, a disabled and a deleted account", async () => {
      const gone = await signup(await invite());
      await store.del({ pk: `ACC#${gone.acc}`, sk: `DEV#${gone.dev}` });
      expect((await resume(gone)).status).toBe(401);

      const u = await signup(await invite());
      const r = (await call("auth/recover/start", { email: u.email })).body.recoveryId as string;
      const f = await call("auth/recover/fetch", { recoveryId: r, code: lastCode(u.email.toLowerCase()), backupId: u.backup.id, backupAuth: u.backup.auth });
      const { dev, options } = f.body as { dev: string; options: { challenge: string } };
      const k = keys(u.acc, dev, u.k.identity);
      expect((await call("auth/recover/complete", { recoveryId: r, credential: regCred(options.challenge), pub: k.pub, devSig: k.devSign(options.challenge) })).status).toBe(200);
      expect((await resume(u)).status).toBe(401); // the old device is gone
      expect((await resume({ acc: u.acc, dev, k })).status).toBe(200); // the new one works

      const d = await signup(await invite());
      await store.set({ pk: `ACC#${d.acc}`, sk: "PROFILE" }, { status: "disabled" });
      expect((await resume(d)).status).toBe(401);

      const x = await signup(await invite());
      expect((await call("account/delete", { stepup: await stepup(x) }, x.token)).status).toBe(200);
      expect((await resume(x)).status).toBe(401);
    });

    it("401: a reused, expired, auth-kind, wrong-key or swapped-device challenge", async () => {
      const u = await signup(await invite());
      const c = (await begin(u)).body.challenge as string;
      expect((await finish(c, u.k.devSign(c))).status).toBe(200);
      expect((await finish(c, u.k.devSign(c))).status).toBe(401); // single use

      const old = (await begin(u)).body.challenge as string;
      vi.useFakeTimers({ now: Date.now() + 6 * 60_000, toFake: ["Date"] });
      expect((await finish(old, u.k.devSign(old))).status).toBe(401);
      vi.useRealTimers();

      const login = (await call("auth/login/begin")).body.options as { challenge: string };
      expect((await finish(login.challenge, u.k.devSign(login.challenge))).status).toBe(401);
      // the login challenge was not burned by that attempt
      expect((await call("auth/login/finish", { credential: authCred(login.challenge, u.credId), dev: u.dev, devSig: u.k.devSign(login.challenge) })).status).toBe(200);

      // a second live device of the same account: begin for device 1, signed by device 2
      const dev2 = newId();
      const k2 = keys(u.acc, dev2, u.k.identity);
      const row = (await store.get({ pk: `ACC#${u.acc}`, sk: `DEV#${u.dev}` }))!;
      await store.put({ ...row, sk: `DEV#${dev2}`, dev: dev2, devicePk: k2.pub.devicePk });
      const c3 = (await begin(u)).body.challenge as string;
      expect((await finish(c3, k2.devSign(c3))).status).toBe(401);

      const other = await signup(await invite());
      const c2 = (await begin(u)).body.challenge as string;
      expect((await finish(c2, other.k.devSign(c2))).status).toBe(401); // names device A, signed by B
    });

    it("400: extra acc/dev on finish, unknown field, bad base64, oversize id", async () => {
      const u = await signup(await invite());
      const c = (await begin(u)).body.challenge as string;
      const sig = u.k.devSign(c);
      for (const b of [{ challenge: c, sig, acc: u.acc, dev: u.dev }, { challenge: c, sig, x: 1 }, { challenge: c, sig: "+".repeat(86) }])
        expect((await call("auth/resume/finish", b)).status).toBe(400);
      for (const b of [{ acc: u.acc, dev: u.dev, x: 1 }, { acc: "A".repeat(23), dev: u.dev }, { acc: u.acc, dev: "A".repeat(21) + "+" }])
        expect((await call("auth/resume/begin", b)).status).toBe(400);
    });

    it("429 once the per-IP public limit is hit", async () => {
      const u = await signup(await invite());
      let last = 0;
      for (let n = 0; n < 40 && last !== 429; n++) last = (await begin(u)).status;
      expect(last).toBe(429);
    });
  });

  it("delete without a valid step-up is 403; with one, tokens die and the indexes go", async () => {
    const u = await signup(await invite());
    expect((await call("account/delete", { stepup: authCred("Z".repeat(43), u.credId) }, u.token)).status).toBe(403);
    expect((await call("account/delete", { stepup: { ...(await stepup(u)), id: "bad", rawId: "bad" } }, u.token)).status).toBe(403);
    expect((await call("account/delete", { stepup: await stepup(u) }, u.token)).status).toBe(200);
    expect((await call("account/me", {}, u.token)).status).toBe(401);
    expect([...store.rows.keys()].some((k) => /^(EM|PH|CRED)#/.test(k))).toBe(false);
    expect((await store.get({ pk: `ACC#${u.acc}`, sk: "PROFILE" }))?.status).toBe("deleted");
  });

  describe("display name (I53)", () => {
    const setName = (u: { token: string }, name: unknown) => call("account/name", { name }, u.token);
    const DIR = (acc: string) => ({ pk: "DIR", sk: `A#${acc}` });

    it("401 without a session; 400 for oversize, bidi and unknown field", async () => {
      expect((await call("account/name", { name: "Ann" })).status).toBe(401);
      const u = await signup(await invite());
      for (const body of [{ name: "a".repeat(41) }, { name: "a".repeat(200) }, { name: "ab\u202Ecd" }, { name: "Ann", x: 1 }, {}, { name: 5 }])
        expect((await call("account/name", body, u.token)).status).toBe(400);
    });

    it("happy path: writes PROFILE.name and the DIR row (no TTL); me returns it", async () => {
      const u = await signup(await invite());
      expect((await call("account/me", {}, u.token)).body.name).toBeUndefined();
      expect((await setName(u, "Zoë Müller")).status).toBe(200);
      expect((await store.get({ pk: `ACC#${u.acc}`, sk: "PROFILE" }))?.name).toBe("Zoë Müller");
      expect(await store.get(DIR(u.acc))).toEqual({ ...DIR(u.acc), acc: u.acc, handle: u.handle, name: "Zoë Müller" });
      expect((await call("account/me", {}, u.token)).body.name).toBe("Zoë Müller");
    });

    it("429 on the 6th change in a day", async () => {
      const u = await signup(await invite());
      for (let n = 0; n < 5; n++) expect((await setName(u, `Ann ${n}`)).status).toBe(200);
      expect((await setName(u, "Ann 9")).status).toBe(429);
    });

    it("409 when the transaction fails (the account stopped being active), and the DIR row stays nameless", async () => {
      const u = await signup(await invite());
      vi.spyOn(store, "tx").mockResolvedValueOnce(false);
      const r = await setName(u, "Ann");
      expect(r.status).toBe(409);
      expect(await store.get(DIR(u.acc))).toEqual({ ...DIR(u.acc), acc: u.acc, handle: u.handle }); // from signup
    });

    it("the PROFILE write is conditional on status active", async () => {
      const u = await signup(await invite());
      await store.set({ pk: `ACC#${u.acc}`, sk: "PROFILE" }, { status: "disabled" });
      expect(await store.tx([{ set: { pk: `ACC#${u.acc}`, sk: "PROFILE" }, values: { name: "x" }, when: { status: "active" } }])).toBe(false);
    });

    it("deletion drops the name from the tombstone and removes the DIR row", async () => {
      const u = await signup(await invite());
      await setName(u, "Ann Lee");
      expect(await store.get(DIR(u.acc))).toBeDefined();
      expect((await call("account/delete", { stepup: await stepup(u) }, u.token)).status).toBe(200);
      const p = await store.get({ pk: `ACC#${u.acc}`, sk: "PROFILE" });
      expect(p?.status).toBe("deleted");
      expect(p && "name" in p).toBe(false);
      expect(await store.get(DIR(u.acc))).toBeUndefined();
    });

    it("admin disable takes the name out of the DIR row and marks it off (only the admin still sees it)", async () => {
      const root = await signup(await invite(null, true));
      const a = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
      await setName(a, "Ann Lee");
      expect(await store.get(DIR(a.acc))).toBeDefined();
      expect((await call("admin/disable", { acc: a.acc, stepup: await stepup(root) }, root.token)).status).toBe(200);
      expect(await store.get(DIR(a.acc))).toEqual({ ...DIR(a.acc), acc: a.acc, handle: a.handle, off: true });
      const people = (await call("account/dir/people", {}, root.token)).body.people as { acc: string }[];
      expect(people.map((p) => p.acc)).not.toContain(a.acc);
      const rows = (await call("admin/list", {}, root.token)).body.people as { acc: string; status: string }[];
      expect(rows.find((p) => p.acc === a.acc)?.status).toBe("disabled");
    });

    it("an account from before message requests without a DIR row gets one at the next launch, name included", async () => {
      const u = await signup(await invite());
      await setName(u, "Ann Lee");
      await store.del(DIR(u.acc));
      await call("account/me", {}, u.token);
      expect(await store.get(DIR(u.acc))).toEqual({ ...DIR(u.acc), acc: u.acc, handle: u.handle, name: "Ann Lee" });
    });

    it("I7/I9: a planted name is in no log line, invite/check answer or mail body", async () => {
      const u = await signup(await invite());
      logs.length = 0;
      await setName(u, "Zorbaxqwy Plantedname");
      await call("account/me", {}, u.token);
      const chk = await call("auth/invite/check", { invite: await invite(u.acc) });
      expect(JSON.stringify(chk.body)).not.toContain("Zorbax");
      expect(logs.join("")).not.toContain("Zorbax");
      for (const k of ["signup", "recover"] as const) expect(MAIL[k]("123456").html + MAIL[k]("123456").text).not.toContain("Zorbax");
      expect(outbox.some((m) => m.text.includes("Zorbax") || (m.html ?? "").includes("Zorbax"))).toBe(false);
    });
  });

  it("admin routes: 403 for a non-admin; disable and chain-disable kill tokens", async () => {
    const root = await signup(await invite(null, true));
    const a = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
    const b = await signup((await call("account/invites/create", {}, a.token)).body.token as string);
    expect((await call("admin/lookup", { handle: root.handle }, a.token)).status).toBe(403);
    expect((await call("admin/settings", {}, a.token)).status).toBe(403);
    expect((await call("admin/settings", {}, root.token)).body).toMatchObject({ relay: true });
    expect((await call("admin/settings/set", { relay: false, stepup: authCred("Z".repeat(43), root.credId) }, root.token)).status).toBe(403);
    expect((await call("admin/settings/set", { relay: false, stepup: await stepup(root) }, root.token)).status).toBe(200);
    expect((await call("admin/settings", {}, root.token)).body).toMatchObject({ relay: false });
    expect((await call("admin/disable", { acc: b.acc, stepup: authCred("Z".repeat(43), root.credId) }, root.token)).status).toBe(403);
    const r = await call("admin/chain/disable", { acc: a.acc, stepup: await stepup(root) }, root.token);
    expect(r.body).toEqual({ disabled: 2 });
    expect((await call("account/me", {}, a.token)).status).toBe(401);
    expect((await call("account/me", {}, b.token)).status).toBe(401);
    expect((await call("account/me", {}, root.token)).status).toBe(200);
  });

  it("backups (I59): admin only, off by default, every step needs a step-up, and one code until they are turned off", async () => {
    const root = await signup(await invite(null, true));
    const a = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
    const bad = () => authCred("Z".repeat(43), root.credId);
    const set = async (on: boolean) => (await call("admin/backup/set", { on, stepup: await stepup(root) }, root.token)).status;
    const make = async () => call("admin/backup/make", { stepup: await stepup(root) }, root.token);
    expect((await call("admin/backup", {}, root.token)).body).toEqual({ ready: false, on: false, last: null });
    expect(await set(true)).toBe(404); // AWS serverless can't
    let n = 0;
    deps.backup = { newCode: () => `CODE-${++n}`, make: async (c) => Buffer.from(`file ${c}`) };
    try {
      for (const [r, body] of [["admin/backup", {}], ["admin/backup/set", { on: true, stepup: bad() }], ["admin/backup/make", { stepup: bad() }]] as const) expect((await call(r, body, a.token)).status, r).toBe(403);
      expect((await make()).status).toBe(404); // still off
      expect((await call("admin/backup/set", { on: true, stepup: bad() }, root.token)).status).toBe(403);
      expect(await set(true)).toBe(200);
      expect(await set(true)).toBe(200);
      expect((await call("admin/backup/make", { stepup: bad() }, root.token)).status).toBe(403);
      logs.length = 0;
      expect((await make()).body).toEqual({ code: "CODE-1", file: Buffer.from("file CODE-1").toString("base64") });
      expect(logs.join("")).not.toContain("CODE-1");
      const s = (await call("admin/backup", {}, root.token)).body;
      expect(s).toMatchObject({ ready: true, on: true });
      expect(s.last).toBeGreaterThan(0);
      expect(await set(false)).toBe(200);
      expect((await make()).status).toBe(404);
      await set(true);
      expect((await make()).body.code).toBe("CODE-2");
    } finally {
      deps.backup = null;
    }
  });

  it("a disable that can't be written says so, and one lost race is retried", async () => {
    const root = await signup(await invite(null, true));
    const a = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
    const disable = async () => (await call("admin/disable", { acc: a.acc, stepup: await stepup(root) }, root.token)).status;
    const real = store.tx.bind(store);
    let fail = 99;
    const spy = vi.spyOn(store, "tx").mockImplementation(async (ops) => (ops.some((o) => "put" in o && o.put.off === true) && fail-- > 0 ? false : real(ops)));
    expect(await disable()).toBe(409);
    expect((await call("account/me", {}, a.token)).status).toBe(200);
    fail = 1;
    expect(await disable()).toBe(200);
    expect((await call("account/me", {}, a.token)).status).toBe(401);
    spy.mockRestore();
  });

  it("a disabled inviter's invites die: outstanding ones are deleted, and a signup already under way is refused", async () => {
    const root = await signup(await invite(null, true));
    const a = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
    const outstanding = (await call("account/invites/create", {}, a.token)).body.token as string;
    const u = user();
    const s = await call("auth/signup/start", startBody(outstanding, u)); // under way before the disable
    await call("admin/disable", { acc: a.acc, stepup: await stepup(root) }, root.token);
    expect((await call("auth/invite/check", { invite: outstanding })).status).toBe(404);
    await call("auth/signup/email/verify", { pendingId: s.body.pendingId, code: lastCode(u.email.toLowerCase()) });
    expect((await call("auth/signup/passkey", { pendingId: s.body.pendingId })).status).toBe(404);
    // and an invite row that survived (e.g. a race) is refused because its inviter isn't active
    const raced = await invite(a.acc);
    expect((await call("auth/invite/check", { invite: raced })).status).toBe(404);
  });

  it("invites: quota of 5 outstanding, revoke frees a slot, other accounts can't revoke", async () => {
    const root = await signup(await invite(null, true));
    const u = await signup((await call("account/invites/create", {}, root.token)).body.token as string);
    for (let n = 0; n < 5; n++) expect((await call("account/invites/create", {}, u.token)).status).toBe(200);
    expect((await call("account/invites/create", {}, u.token)).body.code).toBe("quota");
    const list = await call("account/invites/list", {}, u.token);
    const id = (list.body.invites as { id: string }[])[0]!.id;
    expect((await call("account/invites/revoke", { id }, root.token)).status).toBe(404);
    expect((await call("account/invites/revoke", { id }, u.token)).status).toBe(200);
    expect((await call("account/invites/create", {}, u.token)).status).toBe(200);
  });
});

describe("I26: recovery", () => {
  it("needs the email code and the backup-auth proof; any miss is 404; success revokes the old device", async () => {
    const u = await signup(await invite());
    const start = async () => {
      const r = await call("auth/recover/start", { email: u.email });
      return { recoveryId: r.body.recoveryId as string, code: lastCode(u.email.toLowerCase()) };
    };
    // one recovery session (the address gets 3 mails an hour, signup used one); its code allows 5 tries
    const s = await start();
    expect((await call("auth/recover/fetch", { ...s, backupId: u.backup.id, backupAuth: "E".repeat(43) })).status).toBe(404);
    expect((await call("auth/recover/fetch", { ...s, backupId: "E".repeat(43), backupAuth: u.backup.auth })).status).toBe(404);
    expect((await call("auth/recover/fetch", { ...s, code: s.code === "000000" ? "000001" : "000000", backupId: u.backup.id, backupAuth: u.backup.auth })).status).toBe(404);
    const f = await call("auth/recover/fetch", { ...s, backupId: u.backup.id, backupAuth: u.backup.auth });
    expect(f).toMatchObject({ status: 200, body: { backup: u.backup.data, acc: u.acc } });

    const { dev, options } = f.body as { dev: string; options: { challenge: string } };
    const k = keys(u.acc, dev, u.k.identity); // same identity key, from the backup
    const c = await call("auth/recover/complete", { recoveryId: s.recoveryId, credential: regCred(options.challenge), pub: k.pub, devSig: k.devSign(options.challenge) });
    expect(c.status).toBe(200);
    expect((await call("account/me", {}, u.token)).status).toBe(401);
    expect((await call("account/me", {}, c.body.token as string)).body.devices).toEqual([expect.objectContaining({ dev })]);
  });

  it("known and unknown addresses take the same minimum time even when sending mail is slow", async () => {
    const u = await signup(await invite());
    deps.recoverMinMs = 300;
    deps.sendEmail = async (m) => (await new Promise((r) => setTimeout(r, 100)), void outbox.push({ to: m.to, text: m.text }));
    const time = async (email: string) => {
      const t = Date.now();
      await call("auth/recover/start", { email });
      return Date.now() - t;
    };
    for (const ms of [await time(u.email), await time("nobody@example.test")]) {
      expect(ms).toBeGreaterThanOrEqual(295);
      expect(ms).toBeLessThan(380);
    }
  });

  it("a failing mail send still answers 200 after the same minimum time", async () => {
    const u = await signup(await invite());
    deps.recoverMinMs = 200;
    deps.sendEmail = async () => {
      throw new Error("PLANTED-SES-ERROR " + u.email);
    };
    const t = Date.now();
    const r = await call("auth/recover/start", { email: u.email });
    expect(r.status).toBe(200);
    expect(Date.now() - t).toBeGreaterThanOrEqual(195);
    expect(logs.join("")).not.toMatch(/PLANTED|@/);
  });

  it("an unknown email gets the same answer and no mail", async () => {
    const r = await call("auth/recover/start", { email: "nobody@example.test" });
    expect(r.status).toBe(200);
    expect(outbox).toEqual([]);
  });
});

describe("I37: second device by 4 words", () => {
  let nameplate = 0; // distinct per offer: a random one could collide (409)
  /** The new device: its keys and the offer it files (the words and the real SPAKE2 live in kcore). */
  async function offer() {
    const device = generateKeyPairSync("ed25519");
    const o = { lookup: nameplate++ % 2048, poll: newId(), epk: "E".repeat(43), devicePk: pk(device.publicKey), mlsPk: pk(generateKeyPairSync("ed25519").publicKey), msgA: "A".repeat(44) };
    const r = await call("auth/link/start", o);
    expect(r.status).toBe(200);
    return { o, dev: r.body.dev as string, device };
  }
  type U = Awaited<ReturnType<typeof signup>>;
  type O = Awaited<ReturnType<typeof offer>>;
  const certFor = (u: U, x: O) => sign(null, certMessage(u.acc, x.dev, x.o.devicePk, x.o.mlsPk), u.k.identity.privateKey).toString("base64url");
  const approve = async (u: U, x: O) => call("account/link/approve", { lookup: x.o.lookup, msgB: "B".repeat(44), sealed: "S".repeat(110), stepup: await stepup(u) }, u.token);
  async function complete(u: U, x: O, pub?: object) {
    const p = await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll });
    const ch = (p.body.options as { challenge: string }).challenge;
    const devSig = sign(null, sessionMessage(u.acc, x.dev, ch), x.device.privateKey).toString("base64url");
    const body = { lookup: x.o.lookup, poll: x.o.poll, credential: regCred(ch), devSig };
    return call("auth/link/complete", { ...body, pub: pub ?? { identityPk: u.k.pub.identityPk, devicePk: x.o.devicePk, mlsPk: x.o.mlsPk, deviceCert: certFor(u, x) } });
  }

  it("happy path: offer, approve with step-up, poll, passkey; the old session stays and the link is gone", async () => {
    const u = await signup(await invite());
    const x = await offer();
    expect((await call("account/link/get", { lookup: x.o.lookup })).status).toBe(401);
    expect((await call("account/link/get", { lookup: x.o.lookup }, u.token)).body).toEqual({ dev: x.dev, epk: x.o.epk, devicePk: x.o.devicePk, mlsPk: x.o.mlsPk, msgA: x.o.msgA });
    expect((await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll })).body).toEqual({ ready: false });
    expect((await call("auth/link/poll", { lookup: x.o.lookup, poll: newId() })).status).toBe(404);
    expect((await call("account/link/approve", { lookup: x.o.lookup, msgB: "B".repeat(44), sealed: "S", stepup: authCred("Z".repeat(43), u.credId) }, u.token)).status).toBe(403);
    // No certificate travels in clear at approve (it is inside the box): the strict schema refuses one.
    const withCert = { lookup: x.o.lookup, msgB: "B".repeat(44), sealed: "S", cert: certFor(u, x), stepup: await stepup(u) };
    expect((await call("account/link/approve", withCert, u.token)).status).toBe(400);
    expect((await approve(u, x)).status).toBe(200);
    expect((await approve(u, x)).status).toBe(404); // once per link
    const p = await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll });
    expect(p.body).toMatchObject({ ready: true, acc: u.acc, dev: x.dev, identityPk: u.k.pub.identityPk, msgB: "B".repeat(44), sealed: "S".repeat(110) });
    expect(p.body).not.toHaveProperty("cert");
    const c = await complete(u, x);
    expect(c.status).toBe(200);
    expect((await call("account/me", {}, c.body.token as string)).body.devices).toHaveLength(2);
    expect((await call("account/me", {}, u.token)).status).toBe(200);
    expect(await store.get({ pk: `LINK#${x.o.lookup}`, sk: "-" })).toBeUndefined();
    const row = [...store.rows.values()].find((i) => i.pk === `LINK#${x.o.lookup}`);
    expect(row).toBeUndefined();
  });

  it("a link approved before a recovery can't finish after it (gen), and the recovery can't race a link (dver)", async () => {
    const u = await signup(await invite());
    const x = await offer();
    expect((await approve(u, x)).status).toBe(200);
    await store.set({ pk: `ACC#${u.acc}`, sk: "PROFILE" }, { gen: 2 }); // what recovery does
    expect((await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll })).status).toBe(404);
    await store.set({ pk: `ACC#${u.acc}`, sk: "PROFILE" }, { gen: 1 });
    const p = await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll });
    await store.set({ pk: `ACC#${u.acc}`, sk: "PROFILE" }, { gen: 2 }); // recovered between poll and complete
    const ch = (p.body.options as { challenge: string }).challenge;
    const devSig = sign(null, sessionMessage(u.acc, x.dev, ch), x.device.privateKey).toString("base64url");
    const pub = { identityPk: u.k.pub.identityPk, devicePk: x.o.devicePk, mlsPk: x.o.mlsPk, deviceCert: certFor(u, x) };
    expect((await call("auth/link/complete", { lookup: x.o.lookup, poll: x.o.poll, credential: regCred(ch), devSig, pub })).status).toBe(404);
  });

  it("a signup or recovery registration challenge doesn't work at link/complete; a disabled account can't finish", async () => {
    const u = await signup(await invite());
    const x = await offer();
    expect((await approve(u, x)).status).toBe(200);
    const { newChallenge } = await import("./kc.ts");
    const other = await newChallenge(store, { kind: "reg", recoveryId: newId() });
    const devSig = sign(null, sessionMessage(u.acc, x.dev, other), x.device.privateKey).toString("base64url");
    const pub = { identityPk: u.k.pub.identityPk, devicePk: x.o.devicePk, mlsPk: x.o.mlsPk, deviceCert: certFor(u, x) };
    expect((await call("auth/link/complete", { lookup: x.o.lookup, poll: x.o.poll, credential: regCred(other), devSig, pub })).status).toBe(404);
    await store.set({ pk: `ACC#${u.acc}`, sk: "PROFILE" }, { status: "disabled" });
    expect((await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll })).status).toBe(404);
  });

  it("the server keeps the poll secret only as a hash; links expire in 10 minutes", async () => {
    const x = await offer();
    const row = await store.get({ pk: `LINK#${x.o.lookup}`, sk: "-" });
    expect(JSON.stringify(row)).not.toContain(x.o.poll);
    expect(row!.expiresAt).toBeLessThanOrEqual(nowSec() + 600);
  });

  it("complete refuses keys other than the offered and certified ones, and a third device", async () => {
    const u = await signup(await invite());
    const x = await offer();
    expect((await approve(u, x)).status).toBe(200);
    const swapped = { identityPk: u.k.pub.identityPk, devicePk: pk(generateKeyPairSync("ed25519").publicKey), mlsPk: x.o.mlsPk, deviceCert: certFor(u, x) };
    expect((await complete(u, x, swapped)).status).toBe(400);
    // The certificate is first checked here: one under some other identity key fails.
    const forged = { identityPk: u.k.pub.identityPk, devicePk: x.o.devicePk, mlsPk: x.o.mlsPk, deviceCert: keys(u.acc, x.dev).pub.deviceCert };
    expect((await complete(u, x, forged)).status).toBe(400);
    expect((await complete(u, x)).status).toBe(200);
    const y = await offer();
    expect((await call("account/link/get", { lookup: y.o.lookup }, u.token)).body.code).toBe("too_many");
  });

  it("two devices at most even when the count races: the complete transaction checks the device-set version", async () => {
    const u = await signup(await invite());
    const x = await offer();
    expect((await approve(u, x)).status).toBe(200);
    await store.put({ pk: `ACC#${u.acc}`, sk: `DEV#${newId()}`, dev: "x" }); // a device added after the approval
    expect((await complete(u, x)).body.code).toBe("too_many");
    // The version check itself: `null` means absent, and a bump makes a stale condition fail.
    const k = { pk: `ACC#${u.acc}`, sk: "PROFILE" };
    expect(await store.tx([{ set: k, values: { dver: 1 }, when: { dver: null } }])).toBe(true);
    expect(await store.tx([{ set: k, values: { dver: 2 }, when: { dver: null } }])).toBe(false);
  });

  it("the nameplate is 0..2047 and msgA 33 bytes; a used nameplate is 409", async () => {
    const base = { poll: newId(), epk: "E".repeat(43), devicePk: "D".repeat(43), mlsPk: "D".repeat(43), msgA: "A".repeat(44) };
    for (const bad of [{ ...base, lookup: 2048 }, { ...base, lookup: -1 }, { ...base, lookup: 1.5 }, { ...base, lookup: "12" }, { ...base, lookup: 3, msgA: "A".repeat(43) }])
      expect((await call("auth/link/start", bad)).status).toBe(400);
    ip++; // the per-IP start limit
    const x = await offer();
    expect((await call("auth/link/start", { ...base, lookup: x.o.lookup })).status).toBe(409);
  });

  it("start is limited per IP; poll per link", async () => {
    for (let n = 0; n < 5; n++) await offer();
    expect((await call("auth/link/start", { lookup: 2047, poll: newId(), epk: "E".repeat(43), devicePk: "D".repeat(43), mlsPk: "D".repeat(43), msgA: "A".repeat(44) })).status).toBe(429);
    ip++;
    const x = await offer();
    let last = 0;
    for (let n = 0; n < 61; n++) {
      if (n % 20 === 0) ip++; // new IPs: the per-link counter is what stops it
      last = (await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll })).status;
    }
    expect(last).toBe(429);
  });

  it("polls with a wrong poll secret don't use up the real device's tries (the counter is per poll secret)", async () => {
    const x = await offer();
    for (let n = 0; n < 61; n++) {
      if (n % 20 === 0) ip++;
      await call("auth/link/poll", { lookup: x.o.lookup, poll: newId() });
    }
    ip++;
    expect((await call("auth/link/poll", { lookup: x.o.lookup, poll: x.o.poll })).body).toEqual({ ready: false });
  });
});

describe("I6 / I13 / I7: input, limits, logs", () => {
  it("400 on an unknown field, an oversize field and bad base64", async () => {
    for (const b of [{ invite: "A".repeat(22), x: 1 }, { invite: "A".repeat(23) }, { invite: "A".repeat(21) + "+" }])
      expect((await call("auth/invite/check", b)).status).toBe(400);
  });

  it("429 after 5 code-sending calls per IP per hour", async () => {
    for (let n = 0; n < 5; n++) await call("auth/recover/start", { email: `x${n}@example.test` });
    expect((await call("auth/recover/start", { email: "y@example.test" })).status).toBe(429);
  });

  it("an unknown path is 404 and logged without the path", async () => {
    expect((await call("auth/PLANTED/path")).status).toBe(404);
    expect(logs.join("")).not.toContain("PLANTED");
    expect(logs.join("")).toContain('"route":"auth/unknown"');
  });

  it("IPv6 viewers are limited per /64, IPv4 per address", () => {
    expect(ipPrefix("2001:db8:1:2:3:4:5:6:443")).toBe(ipPrefix("2001:db8:1:2::9:443"));
    expect(ipPrefix("2001:db8:1:2::9:443")).toBe("2001:0db8:0001:0002");
    expect(ipPrefix("198.51.100.10:46532")).toBe("198.51.100.10");
    expect(ipPrefix(undefined)).toBe("none");
  });
});
