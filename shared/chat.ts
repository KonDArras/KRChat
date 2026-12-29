// Step 5 slice A wire contract: KeyPackages, directory, 1:1 chats, mailbox. Content is `ct` (MLS ciphertext,
// base64url) only; the server never sees a handle-to-text link, message text or the sender of a mailbox row (I1).
import { z } from "zod";
import { B32, Handle, Id, Sig } from "./auth.ts";
import { DirEntry, MAX_DIR } from "./dir.ts";

const b64 = (min: number, max: number) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/);
const obj = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();

/** A serialized MLS KeyPackage (about 450 characters). */
export const Kp = b64(1, 1024);
/** MLS ciphertext: a 4,000-character message padded and framed fits; so does a 1:1 Welcome (I6). */
export const MAX_CT = 18_432;
export const Ct = b64(1, MAX_CT);
/** A Welcome carries the ratchet tree: a group of 100 people with two devices each stays well under this (stored once). */
export const MAX_WELCOME = 360_000;
export const WelcomeCt = b64(1, MAX_WELCOME);
/** Group size and how many accounts one create or edit may change (one transaction per call). */
export const MAX_GROUP = 100;
export const MAX_GROUP_CHANGE = 49;
/** Mailbox id: 13-digit ms time ‖ 8 random base64url characters, so ids sort by arrival. */
export const MsgId = z.string().length(21).regex(/^\d{13}[A-Za-z0-9_-]{8}$/);
export const MAX_ONE_TIME_KPS = 20;
export const INBOX_PAGE = 50;

export const Device = obj({ dev: Id, devicePk: B32, mlsPk: B32, deviceCert: Sig });
/** What kcore needs to check a peer (I27): the identity key and every device certificate. */
export const Profile = obj({ acc: Id, handle: Handle, identityPk: B32, devices: z.array(Device).min(1).max(2) });

// ---- requests ----
export const KeysUploadReq = obj({ kps: z.array(Kp).max(MAX_ONE_TIME_KPS), lastResort: Kp.optional() });
export const DirHandleReq = obj({ handle: Handle });
/** Accept a message request. Turning one down is `block`, or just not answering. */
export const FriendReq = obj({ acc: Id });
export const GrpReq = obj({ grp: Id });
/** `restart` replaces a live 1:1 (broken or changed devices) with a new group. */
export const ChatCreateReq = obj({ peer: Id, restart: z.boolean() });
/** `mid` is the sender's id for this send: a retry with the same mid is a no-op (no duplicate delivery). */
export const ChatSendReq = z.discriminatedUnion("kind", [
  // quiet: receipts, reactions, deletes and renames ping open apps but send no push (I35).
  // ring: a call's ring (an "Incoming call" push). to: only these devices of the chat (call signaling).
  obj({ grp: Id, kind: z.literal("app"), mid: Id, ct: Ct, quiet: z.boolean().optional(), ring: z.literal(true).optional(), to: z.array(Id).min(1).max(3).optional() }),
  obj({ grp: Id, kind: z.literal("welcome"), mid: Id, ct: WelcomeCt }),
]);
const Accs = (max: number) => z.array(Id).max(max).refine((a) => new Set(a).size === a.length);
/** A new group with these accounts (not the caller). The name lives inside MLS only. */
export const GroupCreateReq = obj({ accs: Accs(MAX_GROUP_CHANGE).refine((a) => a.length > 0) });
/** Admins only: add and remove accounts, make members admins. */
export const GroupEditReq = obj({ room: Id, add: Accs(MAX_GROUP_CHANGE), remove: Accs(MAX_GROUP_CHANGE), admins: Accs(MAX_GROUP) });
export const RoomReq = obj({ room: Id });
/** A new MLS group for a room whose members or devices changed; `broken`: this device couldn't read the current one. */
export const GroupRekeyReq = obj({ room: Id, broken: z.boolean().optional() });
/** Block or unblock an account. */
export const BlockReq = obj({ acc: Id, on: z.boolean() });
/**
 * A Web Push endpoint: https on one of the browsers' push services only, so the server never POSTs anywhere
 * else (SSRF). It is a capability URL: stored on the device row, never logged (I7).
 */
const PUSH_HOSTS = /^(fcm\.googleapis\.com|([a-z0-9-]+\.)*push\.apple\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com)$/;
export const PushEndpoint = z
  .string()
  .max(1024)
  .refine((u) => {
    try {
      const url = new URL(u);
      return url.protocol === "https:" && url.port === "" && !url.username && !url.password && PUSH_HOSTS.test(url.hostname);
    } catch {
      return false;
    }
  });
/** p256dh (uncompressed P-256 point) and auth (16 bytes): only for encrypting the "Incoming call" push. */
export const PushSubReq = obj({
  endpoint: PushEndpoint,
  p256dh: z.string().max(87).regex(/^B[A-Za-z0-9_-]{86}$/).optional(),
  auth: z.string().max(22).regex(/^[A-Za-z0-9_-]{22}$/).optional(),
});
export const AckReq = obj({ ids: z.array(MsgId).min(1).max(INBOX_PAGE) });

// ---- responses ----
export const KeysRes = obj({ count: z.number().int(), lastResort: z.boolean() });
export const DirGroupRes = obj({
  members: z.array(Profile).min(1).max(MAX_GROUP),
  room: obj({ id: Id, admins: z.array(Id).max(MAX_GROUP) }).optional(),
});
export const ChatCreateRes = obj({
  grp: Id,
  created: z.boolean(),
  members: z.array(Profile).max(MAX_GROUP),
  kps: z.array(obj({ acc: Id, dev: Id, kp: Kp })).max(2 * MAX_GROUP),
  room: Id.optional(),
  admins: z.array(Id).max(MAX_GROUP).optional(),
});
/** Everyone on this server. rel: your friendship with them; `sent` and `received` are open message requests. */
export const Rel = z.enum(["none", "sent", "received", "friend"]);
export const PeopleRes = obj({ people: z.array(DirEntry.extend({ rel: Rel })).max(MAX_DIR) });
export const ChatSendRes = obj({ id: MsgId });
export const InboxRes = obj({
  items: z.array(obj({ id: MsgId, grp: Id, kind: z.enum(["app", "welcome"]), ct: WelcomeCt })).max(INBOX_PAGE),
});

export const chatSchemas = {
  FriendReq, PeopleRes, KeysUploadReq, DirHandleReq, GrpReq, ChatCreateReq, ChatSendReq, AckReq, PushSubReq, GroupCreateReq, GroupEditReq, RoomReq, GroupRekeyReq, BlockReq, KeysRes, Profile, DirGroupRes, ChatCreateRes,
  ChatSendRes, InboxRes,
};
