import type { ZodType } from "zod";
import * as S from "../../shared/auth.ts";
import * as C from "../../shared/chat.ts";
import * as A from "../../shared/arc.ts";
import * as F from "../../shared/files.ts";
import * as K from "../../shared/calls.ts";
import * as D from "../../shared/dir.ts";
import { MAX_BODY_BYTES } from "../../shared/limits.ts";

// public: no session, per-IP limits (30/min in memory, 60 per 10 min in DynamoDB) plus `ipHour` per route.
// session: a live session token; 120 calls per 10 min per account, unless `own`: the handler keeps its own counters
// instead (the chat poll, ack and send). admin: session + the admin flag read from the
// database; 60 per 10 min per account.
export type Route = { auth: "public" | "session" | "admin"; schema: ZodType | null; maxBody?: number; ipHour?: number; own?: true };
export const DEFAULT_MAX_BODY = MAX_BODY_BYTES;

const pub = (schema: ZodType, ipHour?: number): Route => ({ auth: "public", schema, ...(ipHour ? { ipHour } : {}) });
const ses = (schema: ZodType, maxBody?: number): Route => ({ auth: "session", schema, ...(maxBody ? { maxBody } : {}) });
const own = (schema: ZodType, maxBody?: number): Route => ({ auth: "session", schema, own: true, ...(maxBody ? { maxBody } : {}) });
const adm = (schema: ZodType): Route => ({ auth: "admin", schema });

// Keys are "<lambda>/<path below /api/<lambda>/>". Every handler's routes must be here and vice versa (registry.test.ts).
export const ROUTES = {
  hello: { auth: "public", schema: null, maxBody: 0 },
  // 5 per hour per IP for anything that sends a code, and for recovery fetches.
  "auth/invite/check": pub(S.InviteCheckReq),
  "auth/signup/start": pub(S.SignupStartReq, 5),
  "auth/signup/email/verify": pub(S.CodeReq),
  "auth/signup/passkey": pub(S.PendingReq),
  "auth/signup/complete": pub(S.SignupCompleteReq),
  "auth/login/begin": pub(S.Empty),
  "auth/login/finish": pub(S.LoginFinishReq),
  // Session resume by device signature (I52): per-IP limits only, no per-device counter on purpose.
  "auth/resume/begin": pub(S.ResumeBeginReq),
  "auth/resume/finish": pub(S.ResumeFinishReq),
  "auth/recover/start": pub(S.RecoverStartReq, 5),
  "auth/recover/fetch": pub(S.RecoverFetchReq, 5),
  "auth/recover/complete": pub(S.RecoverCompleteReq),
  "auth/link/start": pub(S.LinkStartReq, 5),
  "auth/link/poll": pub(S.LinkPollReq),
  "auth/link/complete": pub(S.LinkCompleteReq),
  // A session route in the auth Lambda: only auth may read the pepper (I11). Its own daily counters.
  "auth/contacts/match": own(A.ContactsMatchReq, 32_768),
  "account/link/get": ses(S.LinkReq),
  "account/link/approve": ses(S.LinkApproveReq),
  "account/me": ses(S.Empty),
  "account/stepup/begin": ses(S.Empty),
  "account/invites/list": ses(S.Empty),
  "account/invites/create": ses(S.Empty),
  "account/invites/revoke": ses(S.RevokeReq),
  "account/devices/remove": ses(S.DeviceRemoveReq),
  "account/delete": ses(S.StepUpReq),
  "account/keys/upload": ses(C.KeysUploadReq),
  "account/dir/handle": ses(C.DirHandleReq),
  "account/dir/people": own(S.Empty),
  "account/friend/accept": ses(C.FriendReq),
  "account/dir/group": ses(C.GrpReq),
  // Name 5/day/account; directory list 10/hour and 30/day/account (in chat.ts).
  "account/name": ses(D.NameReq),
  "account/chat/create": ses(C.ChatCreateReq),
  // A group Welcome may be large (MAX_WELCOME); app messages are still capped at MAX_CT by the schema.
  "account/chat/send": own(C.ChatSendReq, 400_000),
  "account/group/create": ses(C.GroupCreateReq),
  "account/group/edit": ses(C.GroupEditReq),
  "account/group/leave": ses(C.RoomReq),
  "account/group/rekey": ses(C.GroupRekeyReq),
  "account/block": ses(C.BlockReq),
  "account/inbox": own(S.Empty),
  "account/ack": own(C.AckReq),
  "account/push/subscribe": ses(C.PushSubReq),
  "account/push/unsubscribe": ses(S.Empty),
  // History bundles: a bundle is up to 384 KiB, so 512 KiB of base64 plus the envelope.
  "account/arc/put": ses(A.ArcPutReq, 530_000),
  "account/arc/list": own(S.Empty),
  "account/arc/get": own(A.ArcGetReq),
  "account/arc/key": ses(A.ArcKeyReq),
  // Attachments and link previews: presigned S3 URLs after a membership check; unfurl calls the private Lambda.
  "account/blob/put": ses(F.BlobPutReq),
  "account/blob/get": ses(F.BlobGetReq),
  "account/unfurl": ses(F.UnfurlReq),
  // ICE servers for calls and P2P files: Cloudflare STUN, plus TURN credentials within the limits.
  "account/turn": own(K.TurnReq),
  // The unfurl Lambda has no Function URL: only the account Lambda invokes it, after the session check.
  unfurl: { auth: "session", schema: null, maxBody: 0, own: true },
  // The WebSocket Lambda isn't behind wrap(): it checks the session itself in $connect and takes no input.
  ws: { auth: "session", schema: null, maxBody: 0, own: true },
  "admin/list": adm(S.Empty),
  "admin/lookup": adm(S.LookupReq),
  "admin/disable": adm(S.AdminAccReq),
  "admin/chain/disable": adm(S.AdminAccReq),
  "admin/settings": adm(S.Empty),
  "admin/settings/set": adm(S.SettingsReq),
  "admin/backup": adm(S.Empty),
  "admin/backup/set": adm(S.BackupSetReq),
  "admin/backup/make": adm(S.BackupMakeReq),
  "admin/quota": adm(S.QuotaReq),
} as const satisfies Record<string, Route>;

// The anonymous routes (I5): health, invite check, signup, passkey login, session resume, recovery and device linking. Each is rate-limited per IP.
// Written out on purpose: registry.test.ts compares it with the routes marked public, so a new public route needs both.
export const PUBLIC_ROUTES = [
  "hello",
  "auth/invite/check",
  "auth/signup/start",
  "auth/signup/email/verify",
  "auth/signup/passkey",
  "auth/signup/complete",
  "auth/login/begin",
  "auth/login/finish",
  "auth/resume/begin",
  "auth/resume/finish",
  "auth/recover/start",
  "auth/recover/fetch",
  "auth/recover/complete",
  "auth/link/start",
  "auth/link/poll",
  "auth/link/complete",
] as const;
