// RFC 8291 (Message Encryption for Web Push) with RFC 8188 aes128gcm, one record. Used only for the "Incoming call"
// push: the push service sees ciphertext, the browser decrypts it for the service worker. Not E2EE crypto
// (that is kcore's): the server knows it sent a ring. Checked against RFC 8291's example (webpush.test.ts).
import { createECDH, createCipheriv, hkdfSync, randomBytes } from "node:crypto";

const RS = 4096;
const info = (s: string) => Buffer.from(`Content-Encoding: ${s}\0`);

/** The request body for `Content-Encoding: aes128gcm`. `uaPublic` is the subscription's p256dh, `auth` its auth secret. */
export function encryptPush(payload: Buffer, uaPublic: Buffer, auth: Buffer, fixed?: { asPrivate: Buffer; salt: Buffer }): Buffer {
  if (uaPublic.length !== 65 || uaPublic[0] !== 4 || auth.length !== 16 || payload.length > RS - 17 - 86) throw new Error("bad_push_key");
  const ecdh = createECDH("prime256v1");
  if (fixed) ecdh.setPrivateKey(fixed.asPrivate);
  else ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const salt = fixed?.salt ?? randomBytes(16);
  const shared = ecdh.computeSecret(uaPublic);
  const ikm = Buffer.from(hkdfSync("sha256", shared, auth, Buffer.concat([Buffer.from("WebPush: info\0"), uaPublic, asPublic]), 32));
  const cek = Buffer.from(hkdfSync("sha256", ikm, salt, info("aes128gcm"), 16));
  const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, info("nonce"), 12));
  const c = createCipheriv("aes-128-gcm", cek, nonce);
  const ct = Buffer.concat([c.update(Buffer.concat([payload, Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const head = Buffer.alloc(21);
  salt.copy(head);
  head.writeUInt32BE(RS, 16);
  head[20] = asPublic.length;
  return Buffer.concat([head, asPublic, ct]);
}
