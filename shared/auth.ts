// Step 4 wire contract: every request body the auth/account/admin Lambdas accept and every response the
// frontend parses. Bytes travel as base64url without padding. All objects strict, every string and array capped (I6).
import { z } from "zod";
import { DisplayName } from "./name.ts";

// jitless: zod skips its runtime code-generation probe, which our CSP blocks anyway but reports as a Trusted Types
// violation (I14).
z.config({ jitless: true });

const b64 = (min: number, max: number) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/);
/** 16 bytes (acc, dev, pending/recovery ids, invite tokens). */
export const Id = z.string().length(22).regex(/^[A-Za-z0-9_-]{22}$/);
/** 32 bytes (Ed25519 keys, nonces, challenges, backup id/auth, invite ids). */
export const B32 = z.string().length(43).regex(/^[A-Za-z0-9_-]{43}$/);
/** 64 bytes (Ed25519 signatures). */
export const Sig = z.string().length(86).regex(/^[A-Za-z0-9_-]{86}$/);
export const Handle = z.string().min(3).max(20).regex(/^[a-z0-9_]{3,20}$/);
export const Email = z.email().max(254);
export const Code = z.string().length(6).regex(/^\d{6}$/);

// ---- WebAuthn (the exact shapes frontend/src/auth/webauthn.ts sends and reads) ----
const Transport = z.enum(["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"]);
const CredDesc = z.object({ id: b64(1, 1400), type: z.literal("public-key"), transports: z.array(Transport).max(8).optional() }).strict();
const Attachment = z.enum(["platform", "cross-platform"]);

export const RegOptions = z
  .object({
    challenge: B32,
    rp: z.object({ id: z.string().max(253), name: z.string().max(32) }).strict(),
    user: z.object({ id: Id, name: z.string().max(20), displayName: z.string().max(20) }).strict(),
    pubKeyCredParams: z.array(z.object({ type: z.literal("public-key"), alg: z.number().int() }).strict()).max(4),
    timeout: z.number().int(),
    excludeCredentials: z.array(CredDesc).max(4),
    authenticatorSelection: z
      .object({ residentKey: z.literal("required"), requireResidentKey: z.literal(true), userVerification: z.literal("required") })
      .strict(),
    attestation: z.literal("none"),
  })
  .strict();

export const AuthOptions = z
  .object({
    challenge: B32,
    rpId: z.string().max(253),
    timeout: z.number().int(),
    userVerification: z.literal("required"),
    allowCredentials: z.array(CredDesc).max(4).optional(),
  })
  .strict();

export const RegResp = z
  .object({
    id: b64(1, 1400),
    rawId: b64(1, 1400),
    type: z.literal("public-key"),
    response: z
      .object({
        clientDataJSON: b64(1, 2048),
        attestationObject: b64(1, 4096),
        transports: z.array(Transport).max(8).optional(),
        publicKey: b64(1, 1024).optional(),
        publicKeyAlgorithm: z.number().int().optional(),
        authenticatorData: b64(1, 2048).optional(),
      })
      .strict(),
    clientExtensionResults: z.object({ credProps: z.object({ rk: z.boolean() }).strict().optional() }).strict(),
    authenticatorAttachment: Attachment.optional(),
  })
  .strict();

export const AuthResp = z
  .object({
    id: b64(1, 1400),
    rawId: b64(1, 1400),
    type: z.literal("public-key"),
    response: z
      .object({ clientDataJSON: b64(1, 2048), authenticatorData: b64(1, 2048), signature: b64(1, 1024), userHandle: b64(1, 128).optional() })
      .strict(),
    clientExtensionResults: z.object({}).strict(),
    authenticatorAttachment: Attachment.optional(),
  })
  .strict();

/** kcore's public keys (frontend/src/kcore/protocol.ts Pub). */
export const Pub = z.object({ identityPk: B32, devicePk: B32, mlsPk: B32, deviceCert: Sig }).strict();
/** kcore backup: 0x01 ‖ salt16 ‖ nonce24 ‖ ct(16+32+32) ‖ tag16 = 137 bytes = 183 chars. */
export const Backup = z.object({ id: B32, auth: B32, data: z.string().length(183).regex(/^[A-Za-z0-9_-]{183}$/) }).strict();

// ---- requests ----
const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();
export const Empty = obj({});
export const InviteCheckReq = obj({ invite: Id });
export const SignupStartReq = obj({ invite: Id, handle: Handle, email: Email });
export const CodeReq = obj({ pendingId: Id, code: Code });
export const PendingReq = obj({ pendingId: Id });
export const SignupCompleteReq = obj({ pendingId: Id, credential: RegResp, pub: Pub, devSig: Sig, backup: Backup });
export const LoginFinishReq = obj({ credential: AuthResp, dev: Id, devSig: Sig });
export const RecoverStartReq = obj({ email: Email });
export const RecoverFetchReq = obj({ recoveryId: Id, code: Code, backupId: B32, backupAuth: B32 });
export const RecoverCompleteReq = obj({ recoveryId: Id, credential: RegResp, pub: Pub, devSig: Sig });
// Stay logged in: this device's key signs a single-use challenge; no passkey.
export const ResumeBeginReq = obj({ acc: Id, dev: Id });
export const ResumeFinishReq = obj({ challenge: B32, sig: Sig });
export const StepUpReq = obj({ stepup: AuthResp });
export const RevokeReq = obj({ id: B32 });
export const DeviceRemoveReq = obj({ dev: Id, stepup: AuthResp });
export const LookupReq = obj({ handle: Handle });
export const AdminAccReq = obj({ acc: Id, stepup: AuthResp });
export const QuotaReq = obj({ acc: Id, quota: z.number().int().min(0).max(50), stepup: AuthResp });
// ---- second device by 4 words (I37) ----
/** Word 1's index in the BIP39 list (the nameplate); the other 3 words, and all 4 as the SPAKE2 password, never reach the server. */
export const Lookup = z.number().int().min(0).max(2047);
/** A SPAKE2 message (Ed25519 group): 33 bytes. */
const Msg = z.string().length(44).regex(/^[A-Za-z0-9_-]{44}$/);
/**
 * The box under the SPAKE2 key: nonce 24 ‖ (cert 64 ‖ HPKE ciphertext of the archive key, the epoch ring (≤ 32 epochs)
 * and the recovery public key: ≤ 1,300 bytes) ‖ tag 16, so ≤ 1,404 bytes. No certificate travels in clear.
 */
const Sealed = b64(1, 2000);
export const LinkStartReq = obj({ lookup: Lookup, poll: Id, epk: B32, devicePk: B32, mlsPk: B32, msgA: Msg });
export const LinkReq = obj({ lookup: Lookup });
export const LinkPollReq = obj({ lookup: Lookup, poll: Id });
export const LinkApproveReq = obj({ lookup: Lookup, msgB: Msg, sealed: Sealed, stepup: AuthResp });
export const LinkCompleteReq = obj({ lookup: Lookup, poll: Id, credential: RegResp, pub: Pub, devSig: Sig });

// ---- responses ----
export const OkRes = obj({ ok: z.literal(true) });
export const Session = obj({ token: z.string().max(512), exp: z.number().int(), acc: Id, dev: Id });
export const SignupStartRes = obj({ pendingId: Id });
export const EmailVerifyRes = obj({ acc: Id, dev: Id });
export const RegOptionsRes = obj({ options: RegOptions });
export const OptionsRes = obj({ options: AuthOptions });
export const ChallengeRes = obj({ challenge: B32 });
export const RecoverStartRes = obj({ recoveryId: Id });
/** A sealed archive epoch key, `epoch u32 ‖ HPKE ciphertext`: about 115 characters. */
export const Ark = z.string().min(8).max(256).regex(/^[A-Za-z0-9_-]+$/);
export const MAX_ARKS = 16;
/** `arks`: the account's sealed archive epoch keys, which only the words open. */
export const RecoverFetchRes = obj({ backup: Backup.shape.data, acc: Id, dev: Id, options: RegOptions, arks: z.array(Ark).max(MAX_ARKS) });
export const MeRes = obj({
  handle: Handle,
  /** The display name; absent until the account has set one. */
  name: DisplayName.optional(),
  isAdmin: z.boolean(),
  devices: z.array(obj({ dev: Id, createdAt: z.number().int(), current: z.boolean() })).max(2),
  /** This device's KeyPackages on the server: the client refills under 5 or without a last-resort one. */
  keys: obj({ count: z.number().int(), lastResort: z.boolean() }),
  /** The VAPID public key to subscribe with, and whether this device has a push endpoint stored. */
  vapid: z.string().max(100).regex(/^[A-Za-z0-9_-]+$/),
  push: z.boolean(),
});
export const InviteCreateRes = obj({ token: Id });
export const InviteListRes = obj({
  outstanding: z.number().int(),
  quota: z.number().int(),
  invites: z.array(obj({ id: B32, expiresAt: z.number().int() })).max(100),
});
export const LookupRes = obj({ acc: Id, status: z.enum(["active", "disabled", "deleted"]), children: z.number().int() });
/** The admin's list of accounts: what the server knows anyway, never an email. */
export const AdminListRes = obj({
  people: z
    .array(obj({ acc: Id, handle: Handle, status: z.enum(["active", "disabled"]), isAdmin: z.boolean(), quota: z.number().int(), devices: z.number().int(), createdAt: z.number().int(), invitedBy: Handle.nullable() }))
    .max(500),
});
/** Server settings on the Admin page. */
export const SettingsRes = obj({ relay: z.boolean(), relayReady: z.boolean().nullable() });
export const SettingsReq = obj({ relay: z.boolean(), stepup: AuthResp });
/** Backups on the Admin page (I59). `ready`: this kind of server can make them. */
export const BackupRes = obj({ ready: z.boolean(), on: z.boolean(), last: z.number().int().nullable() });
export const BackupSetReq = obj({ on: z.boolean(), stepup: AuthResp });
export const BackupMakeReq = obj({ stepup: AuthResp });
export const BackupMakeRes = obj({ code: z.string().regex(/^[2-9A-Z]{4}(-[2-9A-Z]{4}){4}$/).max(24), file: z.string().max(700_000_000).regex(/^[A-Za-z0-9+/]+={0,2}$/) });
export const ChainDisableRes = obj({ disabled: z.number().int() });
export const LinkStartRes = obj({ dev: Id });
export const LinkGetRes = obj({ dev: Id, epk: B32, devicePk: B32, mlsPk: B32, msgA: Msg });
export const LinkPollRes = z.discriminatedUnion("ready", [
  obj({ ready: z.literal(false) }),
  obj({ ready: z.literal(true), acc: Id, dev: Id, identityPk: B32, msgB: Msg, sealed: Sealed, options: RegOptions }),
]);

export const authSchemas = {
  InviteCheckReq, SignupStartReq, CodeReq, PendingReq, SignupCompleteReq, LoginFinishReq, RecoverStartReq, RecoverFetchReq,
  RecoverCompleteReq, ResumeBeginReq, ResumeFinishReq, StepUpReq, RevokeReq, DeviceRemoveReq, LookupReq, AdminAccReq, QuotaReq, Empty,
  OkRes, Session, SignupStartRes, EmailVerifyRes, RegOptionsRes, OptionsRes, ChallengeRes, RecoverStartRes, RecoverFetchRes, MeRes,
  InviteCreateRes, InviteListRes, LookupRes, SettingsRes, SettingsReq, BackupRes, BackupSetReq, BackupMakeReq, BackupMakeRes, AdminListRes, ChainDisableRes, LinkStartReq, LinkReq, LinkPollReq, LinkApproveReq, LinkCompleteReq,
  LinkStartRes, LinkGetRes, LinkPollRes,
};
