// Step 9 (I13): the account/turn route. STUN always; TURN credentials only within the grants.
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { deps } = await import("./deps.ts");
const { MemoryStore } = await import("./store.ts");
const { issueSession, newId, newB32 } = await import("./kc.ts");
const { TURN, STUN } = await import("./calls.ts");
const { TurnRes } = await import("../../shared/calls.ts");
const account = (await import("../handlers/account.ts")).handler;

let store: InstanceType<typeof MemoryStore>;
let logs: string[];
let calls: number;
const CF = {
  iceServers: [
    { urls: ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:53"] },
    {
      urls: ["turn:turn.cloudflare.com:3478?transport=udp", "turn:turn.cloudflare.com:53?transport=udp", "turns:turn.cloudflare.com:443?transport=tcp", "javascript:alert(1)"],
      username: "u-secret",
      credential: "c-secret",
    },
  ],
};

beforeEach(() => {
  store = new MemoryStore();
  logs = [];
  calls = 0;
  deps.store = async () => store;
  deps.param = async (n: string) => `test-${n}`;
  deps.turn = async () => (calls++, CF);
  vi.spyOn(process.stdout, "write").mockImplementation((s) => (logs.push(String(s)), true));
});

type Res = { status: number; body: Record<string, unknown> };
async function turn(token?: string, body: unknown = {}): Promise<Res> {
  const headers: Record<string, string> = { "x-origin-secret": "test-ORIGIN_SECRET_PARAM" };
  if (token) headers["x-kc-session"] = token;
  const r = (await account({ rawPath: "/api/account/turn", body: JSON.stringify(body), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2)) as {
    statusCode: number;
    body: string;
  };
  return { status: r.statusCode, body: JSON.parse(r.body) as Record<string, unknown> };
}
async function mkUser() {
  const acc = newId();
  const dev = newId();
  await store.put({ pk: `ACC#${acc}`, sk: "PROFILE", handle: `u${acc.slice(0, 5)}`, status: "active", gen: 1, identityPk: newB32() });
  await store.put({ pk: `ACC#${acc}`, sk: `DEV#${dev}`, dev, devicePk: newB32(), mlsPk: newB32(), credId: newId() });
  const token = ((await issueSession(acc, dev, 1)) as { token: string }).token;
  accs.set(token, acc);
  return token;
}
const accs = new Map<string, string>();
const accOf = (t: string) => accs.get(t)!;

describe("account/turn", () => {
  it("needs a session and an empty body", async () => {
    expect((await turn()).status).toBe(401);
    const t = await mkUser();
    expect((await turn(t, { x: 1 })).status).toBe(400);
  });

  it("returns STUN plus cleaned TURN credentials, never port 53 or other schemes, and logs no credential", async () => {
    const r = await turn(await mkUser());
    expect(r.status).toBe(200);
    expect(TurnRes.parse(r.body)).toEqual({
      ice: [STUN, { urls: ["turn:turn.cloudflare.com:3478?transport=udp", "turns:turn.cloudflare.com:443?transport=tcp"], username: "u-secret", credential: "c-secret" }],
    });
    expect(logs.join("")).not.toMatch(/secret/);
  });

  it("STUN only when there is no Cloudflare key, or Cloudflare fails, and those don't use up the grants", async () => {
    const t = await mkUser();
    deps.turn = async () => null;
    expect((await turn(t)).body).toEqual({ ice: [STUN] });
    deps.turn = async () => {
      throw new Error("down");
    };
    expect((await turn(t)).body).toEqual({ ice: [STUN] });
  });

  it("stops handing out TURN after the account's monthly grants, and after everyone's", async () => {
    const month = String(Math.floor(Date.now() / 1000 / (30 * 86_400)));
    const [a, b] = [await mkUser(), await mkUser()];
    await store.put({ pk: `RL#turn#${accOf(a)}`, sk: month, n: TURN.acc });
    expect((await turn(a)).body).toEqual({ ice: [STUN] });
    expect(((await turn(b)).body.ice as unknown[]).length).toBe(2);
    await store.put({ pk: "RL#turn#all", sk: month, n: TURN.all });
    expect((await turn(b)).body).toEqual({ ice: [STUN] });
  });

  it("limits grants per hour per account", async () => {
    const t = await mkUser();
    for (let i = 0; i < TURN.hour; i++) expect(((await turn(t)).body.ice as unknown[]).length).toBe(2);
    expect((await turn(t)).body).toEqual({ ice: [STUN] });
    expect(calls).toBe(TURN.hour);
  });
});

describe("the admin's relay switch", () => {
  it("is on by default; off means STUN only, for everyone", async () => {
    const { getSettings, putSettings } = await import("./settings.ts");
    const t = await mkUser();
    expect(await getSettings(store)).toEqual({ relay: true });
    expect(((await turn(t)).body.ice as unknown[]).length).toBe(2);
    await putSettings(store, { relay: false });
    expect((await turn(t)).body).toEqual({ ice: [STUN] });
  });
});
