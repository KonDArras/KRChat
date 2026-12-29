// Server-side account primitives: ids, HMAC indexes, Ed25519 checks of kcore's signatures, session tokens and
// the WebAuthn glue. node:crypto and @simplewebauthn/server only; no other crypto code (I2).
import { createHash, createHmac, createPublicKey, randomBytes, randomInt, timingSafeEqual, verify } from "node:crypto";
import { verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import type { z } from "zod";
import type { AuthResp, RegResp } from "../../shared/auth.ts";
import { deps } from "./deps.ts";
import { nowSec, type Item, type Store } from "./store.ts";

export const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
export const unb64 = (s: string) => Buffer.from(s, "base64url");
export const newId = () => b64u(randomBytes(16));
export const newB32 = () => b64u(randomBytes(32));
export const sha256 = (x: string | Uint8Array) => createHash("sha256").update(x).digest();
/** Invites are stored only as SHA-256 of the token (I24). */
export const inviteId = (token: string) => b64u(sha256(token));
export const newCode = () => String(randomInt(0, 1_000_000)).padStart(6, "0");
/** Constant-time string compare (hashes first, so lengths may differ). */
export const same = (a: string, b: string) => timingSafeEqual(sha256(a), sha256(b));

const hmac = async (param: string, data: string | Uint8Array) =>
  createHmac("sha256", await deps.param(param)).update(data).digest("base64url");
/** Index: HMAC(pepper, SHA-256(value)), to match the SHA-256 hashes clients upload. I24. */
export const indexHash = (value: string) => hmac("PEPPER_PARAM", sha256(value));
/** The same index from a SHA-256 the client computed (contact matching). */
export const indexHashOfSha = (sha: Uint8Array) => hmac("PEPPER_PARAM", sha);
export const codeHash = (scope: string, code: string) => hmac("PEPPER_PARAM", `kara/code/v1|${scope}|${code}`);
export const rlHash = (v: string) => hmac("RL_PEPPER_PARAM", v);

// ---- kcore signatures (crates/kcore/src/account.rs) ----
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");
export function edVerify(pk: string, msg: Buffer, sig: string): boolean {
  try {
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI, unb64(pk)]), format: "der", type: "spki" });
    return verify(null, msg, key, unb64(sig));
  } catch {
    return false;
  }
}
const cat = (label: string, ...parts: string[]) => Buffer.concat([Buffer.from(label), ...parts.map(unb64)]);
export const certMessage = (acc: string, dev: string, devicePk: string, mlsPk: string) => cat("kara/devcert/v1", acc, dev, devicePk, mlsPk);
export const sessionMessage = (acc: string, dev: string, nonce: string) => cat("kara/session/v1", acc, dev, nonce);

// ---- session tokens: base64url(JSON) "." HMAC; no JWT library ----
export const SESSION_TTL = 15 * 60;
export type Claims = { v: 1; acc: string; dev: string; gen: number; iat: number; exp: number };
const tokenMac = (body: string) => hmac("SESSION_KEY_PARAM", `kara/token/v1|${body}`);

export async function issueSession(acc: string, dev: string, gen: number) {
  const iat = nowSec();
  const exp = iat + SESSION_TTL;
  const body = b64u(Buffer.from(JSON.stringify({ v: 1, acc, dev, gen, iat, exp } satisfies Claims)));
  return { token: `${body}.${await tokenMac(body)}`, exp, acc, dev };
}

export async function readSession(token: unknown): Promise<Claims | null> {
  if (typeof token !== "string" || token.length > 512) return null;
  const [body, mac, extra] = token.split(".");
  if (!body || !mac || extra !== undefined) return null;
  if (!same(mac, await tokenMac(body))) return null;
  try {
    const c = JSON.parse(unb64(body).toString("utf8")) as Claims;
    const ok = c.v === 1 && typeof c.acc === "string" && typeof c.dev === "string" && Number.isInteger(c.gen) && c.exp > nowSec();
    return ok ? c : null;
  } catch {
    return null;
  }
}

// ---- WebAuthn: single-use challenges, discoverable credentials, UV required, attestation none ----
const RP_NAME = "KaraChat";
const TIMEOUT_MS = 5 * 60_000;
const rpId = () => process.env.RP_ID!;
const origins = () => process.env.APP_ORIGIN!.split(",");
type Cred = { pk: string; sk: string; acc: string; dev: string; publicKey: string; counter: number; transports?: string[] };

/** Stores a challenge row (5-minute TTL) with what it was issued for, and returns the challenge. */
export async function newChallenge(store: Store, data: Record<string, unknown>): Promise<string> {
  const challenge = newB32();
  await store.put({ pk: `CH#${challenge}`, sk: "-", ...data, expiresAt: nowSec() + TIMEOUT_MS / 1000 });
  return challenge;
}

export const regOptions = (challenge: string, acc: string, handle: string) => ({
  challenge,
  rp: { id: rpId(), name: RP_NAME },
  user: { id: acc, name: handle, displayName: handle },
  // ES256 first: Windows Hello can't make Ed25519 keys, and Firefox on Windows seemed to offer only "security key" when -8 led.
  pubKeyCredParams: [-7, -257, -8].map((alg) => ({ type: "public-key" as const, alg })),
  timeout: TIMEOUT_MS,
  excludeCredentials: [],
  authenticatorSelection: { residentKey: "required" as const, requireResidentKey: true as const, userVerification: "required" as const },
  attestation: "none" as const,
});

export const authOptions = (challenge: string, creds?: Item[]) => ({
  challenge,
  rpId: rpId(),
  timeout: TIMEOUT_MS,
  userVerification: "required" as const,
  ...(creds ? { allowCredentials: creds.map((c) => ({ id: String(c.credId), type: "public-key" as const })) } : {}),
});

/** Consumes the challenge named in clientDataJSON (conditional delete: a replay finds nothing). */
export async function takeChallenge(store: Store, clientDataJSON: string): Promise<(Item & { challenge: string }) | undefined> {
  let challenge: unknown;
  try {
    challenge = (JSON.parse(unb64(clientDataJSON).toString("utf8")) as { challenge?: unknown }).challenge;
  } catch {
    return undefined;
  }
  if (typeof challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) return undefined;
  const row = await store.del({ pk: `CH#${challenge}`, sk: "-" });
  return row && { ...row, challenge };
}

export async function verifyReg(cred: z.infer<typeof RegResp>, challenge: string) {
  try {
    const r = await verifyRegistrationResponse({
      response: cred as RegistrationResponseJSON,
      expectedChallenge: challenge,
      expectedOrigin: origins(),
      expectedRPID: rpId(),
      requireUserVerification: true,
    });
    if (!r.verified) return null;
    const c = r.registrationInfo.credential;
    return { credId: c.id, publicKey: b64u(c.publicKey), counter: c.counter, transports: c.transports ?? [] };
  } catch {
    return null;
  }
}

/** Verifies an assertion against a stored credential and its challenge; bumps the counter. Returns the credential row. */
export async function verifyAuth(store: Store, cred: z.infer<typeof AuthResp>, challenge: string): Promise<Cred | null> {
  const row = (await store.get({ pk: `CRED#${cred.id}`, sk: "-" })) as Cred | undefined;
  if (!row) return null;
  try {
    const r = await verifyAuthenticationResponse({
      response: cred as AuthenticationResponseJSON,
      expectedChallenge: challenge,
      expectedOrigin: origins(),
      expectedRPID: rpId(),
      requireUserVerification: true,
      credential: { id: cred.id, publicKey: unb64(row.publicKey), counter: row.counter },
    });
    if (!r.verified) return null;
    await store.set({ pk: row.pk, sk: row.sk }, { counter: r.authenticationInfo.newCounter });
    return row;
  } catch {
    return null;
  }
}

/** Fresh passkey assertion of this account, from a challenge issued by /account/stepup/begin. */
export async function stepUpOk(store: Store, acc: string, a: z.infer<typeof AuthResp>): Promise<boolean> {
  const ch = await takeChallenge(store, a.response.clientDataJSON);
  if (!ch || ch.kind !== "stepup" || ch.acc !== acc) return false;
  const c = await verifyAuth(store, a, ch.challenge);
  return c?.acc === acc;
}
