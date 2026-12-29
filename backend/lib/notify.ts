// Step 5 slice B: telling a device it has mail. The open app holds a WebSocket and gets {"t":"mail"}; a device
// without one gets an EMPTY Web Push (no payload, so nothing to encrypt and nothing for the push service to read, I9).
//
// Rows:  DEV#<dev> CONN        {conn}       the device's live WebSocket, 2 h
//        CONN#<conn> -         {acc, dev}   reverse, for $disconnect, 2 h
//        DEV#<dev> PUSHED      -            at most one push per device per 60 s
//        ACC#<acc> DEV#<dev>   push         the push endpoint (never logged, I7), deleted with the device
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { PushEndpoint } from "../../shared/chat.ts";
import { deps } from "./deps.ts";
import { encryptPush } from "./webpush.ts";
import { nowSec, type Store } from "./store.ts";

export const WS_TTL = 2 * 3600; // API Gateway closes a WebSocket after 2 h
const PUSH_GAP = 60;
/** Ring pushes: at most one per device per 10 s, alive 45 s (the ring's length), I46. */
const RING_GAP = 10;
const RING_TTL = 45;
/** The only push body there is: the constant a ring carries, encrypted to the browser. */
const RING_BODY = Buffer.from('{"t":"call"}');
const P256 = /^B[A-Za-z0-9_-]{86}$/;
const AUTH = /^[A-Za-z0-9_-]{22}$/;
const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");

/** The VAPID public key (uncompressed P-256 point, base64url) the browser subscribes with. */
export async function vapidPublic(): Promise<string> {
  const jwk = createPublicKey(createPrivateKey(await deps.param("VAPID_KEY_PARAM"))).export({ format: "jwk" });
  return b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]));
}

/** RFC 8292 VAPID header for one push service origin, valid 12 h. */
export async function vapidAuth(endpoint: string): Promise<string> {
  const key = createPrivateKey(await deps.param("VAPID_KEY_PARAM"));
  const head = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const body = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: nowSec() + 12 * 3600, sub: process.env.APP_ORIGIN!.split(",")[0] }));
  const sig = b64u(sign("sha256", Buffer.from(`${head}.${body}`), { key, dsaEncoding: "ieee-p1363" }));
  return `vapid t=${head}.${body}.${sig}, k=${await vapidPublic()}`;
}

/** Revocation (device removal, recovery, deletion, disable): the device's socket closes and its rows go (I31). */
export async function closeDevice(db: Store, dev: string) {
  const d = await db.del({ pk: `DEV#${dev}`, sk: "CONN" });
  if (!d) return;
  await db.del({ pk: `CONN#${d.conn}`, sk: "-" });
  await deps.wsClose(String(d.conn));
}

export async function dropConn(db: Store, conn: string) {
  const c = await db.del({ pk: `CONN#${conn}`, sk: "-" });
  // ponytail: get-then-delete; a reconnect in between loses its CONN row and falls back to push and the 60 s poll.
  const d = c && (await db.get({ pk: `DEV#${c.dev}`, sk: "CONN" }));
  if (d && d.conn === conn) await db.del({ pk: d.pk, sk: d.sk });
}

export type Notice = "mail" | "quiet" | "ring";
/**
 * One device has new mail: ping its WebSocket, else (other accounts only: your own second device doesn't need a
 * notification for what you sent) one empty push per 60 s. A ring pushes an encrypted `{"t":"call"}` instead (TTL 45 s,
 * one per 10 s), never to `blockers`. Never throws: a failed notice never fails the send.
 */
async function notifyDevice(db: Store, d: { acc: string; dev: string }, fromAcc: string, kind: Notice, blockers: Set<string>) {
  try {
    const c = await db.get({ pk: `DEV#${d.dev}`, sk: "CONN" });
    if (c) {
      if (await deps.wsPost(String(c.conn), '{"t":"mail"}')) return;
      await dropConn(db, String(c.conn));
    }
    if (d.acc === fromAcc || kind === "quiet" || blockers.has(d.acc)) return;
    const row = await db.get({ pk: `ACC#${d.acc}`, sk: `DEV#${d.dev}` });
    if (typeof row?.push !== "string" || !PushEndpoint.safeParse(row.push).success) return; // re-checked (I32)
    const ring = kind === "ring";
    if (!(await db.put({ pk: `DEV#${d.dev}`, sk: ring ? "PUSHRING" : "PUSHED", expiresAt: nowSec() + (ring ? RING_GAP : PUSH_GAP) }, true))) return;
    const headers: Record<string, string> = { TTL: ring ? String(RING_TTL) : "86400", Urgency: "high", Authorization: await vapidAuth(row.push) };
    let body: Buffer | undefined;
    // A ring is encrypted only to a subscription with valid keys (re-checked); without them it is an empty push.
    if (ring && typeof row.pkey === "string" && P256.test(row.pkey) && typeof row.pauth === "string" && AUTH.test(row.pauth)) {
      body = encryptPush(RING_BODY, Buffer.from(row.pkey, "base64url"), Buffer.from(row.pauth, "base64url"));
      Object.assign(headers, { "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream" });
    }
    const status = await deps.pushPost(row.push, headers, body);
    // Gone or unknown: the subscription is dead (removed only if it is still the same one).
    if (status === 404 || status === 410) await db.tx([{ set: { pk: row.pk, sk: row.sk }, values: { push: null }, when: { push: row.push } }]);
  } catch {
    /* best effort: the app's safety poll picks the mail up */
  }
}

/** `quiet` (receipts, reactions, deletes, renames, call signaling; I35, I45): a socket ping only, never a push. */
export async function notifyDevices(db: Store, devs: { acc: string; dev: string }[], fromAcc: string, kind: Notice = "mail", blockers = new Set<string>()) {
  await Promise.all(devs.map((d) => notifyDevice(db, d, fromAcc, kind, blockers)));
}
