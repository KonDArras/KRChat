# ARCHITECTURE

How KaraChat fits together.

## 1. Parts

```
┌──────────── Device: PWA (iPhone home screen / Android TWA APK / desktop browser) ────────────┐
│ React UI ──postMessage──► Web Worker: kcore.wasm (OpenMLS, AEAD, Argon2id)                    │
│     │                          │ IndexedDB (key state, encrypted with a non-extractable key)  │
│ Service worker: Web Push, offline page          WebRTC: calls + P2P files      │
└─────┬──────────────────────────────┬───────────────────────────────┬─────────────────────────┘
      │ HTTPS                        │ WSS (pings + call signaling)   │ STUN / Cloudflare TURN
      ▼                              ▼                                ▼
 CloudFront (chat.example.org) API Gateway WebSocket          other devices (direct)
  ├─ /*        → S3 site bucket        └─► Lambda ws-*
  ├─ /api/*    → Lambda Function URLs (OAC)
  │             └─ account Lambda ──invoke──► karachat-unfurl (no URL, logs-only role)
  └─ blob PUT: presigned S3 URL straight to the blobs bucket (60 s); downloads go through the account Lambda
                     │
                     ▼
              DynamoDB single table (provisioned 25/25, TTL)     SSM Parameter Store (secrets)
              SES (email verify) · Web Push services (Apple/Google)
```

**Hosting.** The above is the AWS target. On a home server the same app and handlers run in one Node process behind Caddy:
SQLite for DynamoDB, a folder for S3, SMTP for SES, `/ws` for the API Gateway socket, a secrets file for SSM. The seam is
`backend/lib/platform.ts`.

## 2. Repo layout

| Path | What |
|---|---|
| `frontend/` | Vite + React + TS + Tailwind PWA. UI only. All crypto goes through the kcore worker. |
| `crates/kcore/` | Rust: OpenMLS, attachment/archive AEAD (history bundles and their epoch keys: `archive.rs`), recovery-code KDF, built with wasm-pack into `frontend/src/kcore/wasm/` (gitignored build output) |
| `backend/handlers/*.ts` | One Lambda per handler (esbuild bundle, Zod validation) |
| `shared/` | Zod schemas and types used by both frontend and backend |
| `backend/platform/aws.ts` | The AWS side of `backend/lib/platform.ts` |
| `hosting/home/` | The home server: platform, Docker files, `setup.sh` |
| `infra/` | Terraform for AWS (prod). `infra/shared/` holds budgets and the cost tag. |
| `android/` | TWA manifest (Bubblewrap). `scripts/build-apk.sh` builds `frontend/public/download/karachat.apk` and its `.well-known/assetlinks.json`. |
| `scripts/` | `deploy.sh`, `build-apk.sh`, `checks.sh` |
| `e2e/` | Playwright tests against the local app and a fake backend |
| `docs/` | security rules (invariants) |

There is one root `package.json` (npm) for frontend, backend and shared.

`frontend/csp.ts` is the single source of the CSP and Trusted Types header. The Vite dev server, `vite preview` and the CloudFront response-headers policy all import it.

## 3. Data model: DynamoDB single table `karachat`

Partition key `pk`, sort key `sk`. `expiresAt` is the TTL attribute and is set on every content row.

| Item | pk | sk | Holds | TTL |
|---|---|---|---|---|
| Account | `ACC#<accId>` | `PROFILE` | handle, display name (plaintext, absent until set), status (active/disabled/deleted), session generation, isAdmin, invite quota, invitedBy, emailHmac, identity public key, backupId, SHA-256(backupAuth), the recovery-code-encrypted backup. A deleted account keeps only status, invitedBy and dates (tombstone for the invite tree: no name) | — |
| Handle index | `H#<handle>` | `-` | accId. After deletion: reserved, no accId | — (30 d when reserved) |
| Email index | `EM#<hmac>` | `-` | accId. `hmac = HMAC(pepper, SHA-256(value))` | — |
| Device | `ACC#<accId>` | `DEV#<devId>` | device public key, MLS public key, device certificate, passkey credId, push endpoint (never logged) | — |
| Passkey | `CRED#<credId>` | `-` | accId, devId, COSE public key, counter | — |
| Invite tree | `ACC#<accId>` | `CHILD#<accId>` | when | — |
| Outstanding invite (owner's list) | `ACC#<accId>` | `INV#<tokenHash>` | expires | 7 d |
| Pending signup / recovery | `PEND#<id>` / `REC#<id>` | `-` | invite, handle, hashed codes, email HMAC, new accId/devId | 1 h |
| Device link | `LINK#<lookup>` | `-` | new device's public keys, HPKE public key, SPAKE2 msgA, poll-secret hash, devId; after approval: accId, msgB, the box (certificate and sealed archive key, under the SPAKE2 key) | 10 min |
| Single-use challenge | `CH#<challenge>` | `-` | what it was issued for: reg, auth, stepup, resume | 5 min |
| KeyPackage | `DEV#<devId>` | `KP#<id>` / `KPL` | MLS KeyPackage: at most 20 one-time ones, plus the last-resort one (`KPL`, kept when claimed) | 27 d (the package lives 28) |
| Group | `GRP#<grpId>` | `META` | member accounts, member device set, the `DM#` key or the room id, for a room the rekeyer's device, `ver`, `stamp` and `welcomed` (no name: the name is encrypted inside MLS) | sliding 30 d from the last send |
| Membership | `ACC#<accId>` | `MEM#<grpId>` | the `DM#` key (under the account, so deletion finds every chat) | sliding 30 d from the last send |
| 1:1 index | `DM#<accA>#<accB>` (sorted) | `-` | grpId | sliding 30 d from the last send |
| Room (group) | `ROOM#<roomId>` | `-` | member accounts, admins, `ver` (membership), `stamp` (members' device sets), current grpId; no name | sliding 30 d from the last send |
| Room index | `ACC#<accId>` | `ROOM#<roomId>` | — (so deletion and device changes find the account's groups) | sliding 30 d from the last send |
| Group message body | `GRP#<grpId>` | `M#<msgId>` | kind, ciphertext, stored once; each device's mailbox row is a reference | 30 d |
| Block | `ACC#<accId>` | `BLK#<otherAcc>` | — (a setting). `BY#` is written in the same transaction | — (deleted on unblock and account deletion) |
| Blocked-by | `ACC#<blockedAcc>` | `BY#<blockerAcc>` | — (the reverse of `BLK#`, so the directory can hide blockers) | — (deleted on unblock and with either account) |
| Directory | `DIR` | `A#<accId>` | accId, handle, display name once set (plaintext, I1 exception), `off` when disabled (then without the name). `account/dir/people` returns the named active ones with `rel` (none, sent, received, friend), minus the caller and the accounts that blocked the caller; the device searches them in memory. `admin/list` shows all | — (deleted with the account) |
| Friendship or message request | `ACC#<accId>` | `FR#<otherAcc>` | `st`: sent, in or ok; one row on each side | — (deleted with either account) |
| Server settings | `CFG` | `-` | `relay` | — |
| Mailbox | `DEV#<devId>` | `MSG#<ms13><rand8>` | grpId, kind (app/welcome), ciphertext; no sender (the MLS credential is the sender) | 30 d |
| Send dedup | `DEV#<devId>` | `SENT#<mid>` | the mailbox id a send got, so a retried send id delivers once | 1 d |
| Archive epoch key | `ACC#<accId>` | `ARK#<epoch, 10 digits>` | `epoch ‖ HPKE ciphertext` of a rotated archive epoch key, sealed to the account's words-derived recovery key; the newest 16 kept | — (a sealed key, not content; deleted with the account) |
| Invite | `INV#<tokenHash>` | `-` | inviter (or admin flag for the bootstrap invite), expires | 7 d (24 h bootstrap) |
| WS connection | `DEV#<devId>` / `CONN#<connId>` | `CONN` / `-` | connectionId / acc and dev (for `$disconnect`) | 2 h |
| Push coalescing | `DEV#<devId>` | `PUSHED` | — (one push per device per 60 s) | 60 s |
| Rate counters / code attempts | `RL#<key>` (IPs only as HMAC) | `<window start>` | count | the window length |

History bundles are S3 objects, not rows: `arc/<accId>/<chat>/<yyyymmdd>/<devId>` in the blobs bucket, kcore
ciphertext only, written for today or yesterday (UTC) only, expired by an `arc/` lifecycle rule after 28 days and never
served past 28 days. The bucket is listed instead of keeping pointer rows.

Attachments are S3 objects too: `f/<scope>/<fid>`, scope `r<roomId>` or `d<accA>_<accB>` (sorted), `fid =
yyyymmdd.size.rand22` (the server's day and the ciphertext size, so no row is needed), kcore ciphertext only, expired by
an `f/` lifecycle rule after 29 days and never served past 29 days.

Group names, message text, file names and URLs are never stored in clear. They exist only inside MLS ciphertext.

## 4. Flows

Three account Lambdas: `auth` (anonymous), `account` (session) and `admin` (session plus the admin flag from the
database), each one file in `backend/handlers/` with internal routes listed in `backend/lib/registry.ts`.

**Signup:** open `/#/invite/<token>` (the token leaves the address bar) → handle + email → 6-digit email code (no
phone) → the server makes accId/devId (kept on a retry) → kcore creates the identity, device, MLS and
archive keys, the 24 words and the backup, on the device only → the words are shown and 3 are confirmed →
`signup/passkey` gives a fresh 5-minute registration challenge → passkey (discoverable, UV required) → `signup/complete`
checks the passkey, the device certificate and a device-key signature over the challenge, then in one transaction consumes
the invite and writes the account, indexes, device and passkey → session token. Nothing is on the server before the words
are confirmed, so a closed app leaves no account without its recovery code (the invite stays usable).

**Login:** a discoverable passkey assertion **and** this device's key signing the same challenge → a 15-minute session
token `{v, acc, dev, gen, iat, exp}` (HMAC, header `X-KC-Session`, memory only). **Resume:** on launch, every 12 minutes while visible, and on expiry, the device
asks `auth/resume/begin {acc, dev}` for a single-use challenge (`CH#`, kind `resume`) and sends back its device-key
signature to `auth/resume/finish`: no passkey, and the server reads acc and dev from the challenge row only. Deletion, device removal and admin actions need a fresh passkey assertion (step-up).
The WebSocket connects with the token in `Sec-WebSocket-Protocol`, checked in `$connect`.

**Recovery:** email → email code (the same mail warns that recovery signs out the other devices) → kcore derives the
backup id and auth proof from the words → the server releases the backup only on both → kcore decrypts it and makes a new
device key → new passkey → every other device and passkey is removed and the session generation bumped.

**Second device:** the new device (`/link`) makes its keys and an HPKE key pair in kcore and shows a
4 words and their QR code; `auth/link/start` files the public half and SPAKE2 msgA under word 1 (the nameplate);
the words never leave the devices. On the first device (Settings) the user scans the QR or types the words →
`account/link/get` → kcore runs SPAKE2, certifies the new keys with the identity key, HPKE-seals only the archive key and
boxes both under the SPAKE2 key → passkey step-up → `account/link/approve` (msgB and the box). The new device polls
`auth/link/poll` (poll secret), finishes SPAKE2, opens the box (a wrong key means new words), checks the cert, opens the archive key,
makes its own passkey → `auth/link/complete` (2 devices at most, checked against the profile's `dver` in the same
transaction). Every chat then rekeys or restarts to include it. The linked device holds no identity key, so it can't
approve further links. No old history moves.

**Names and search:** `account/name {name}` (5 a day) sets the display name on `PROFILE` and the `DIR` row in one transaction. `account/dir/people` returns the directory; the home screen refreshes it (every 30 s while visible), folds the text with `searchKey` and filters in memory, so the query never leaves the device. `dir/handle` answers 404 for an account that blocked the caller.

**Message requests:** a 1:1 with message requests carries `META.fr`. The first normal message writes `FR#` rows (`sent` / `in`); until the receiver accepts (`friend/accept`) or answers, everything else from the sender gets 409 `request_pending`.

**New 1:1 chat:** pick someone from `account/dir/people` → `account/dir/handle` (account id, identity key, certified devices; the
worker pins the identity key) → `account/chat/create {peer}` (one live `DM#` per pair; claims one KeyPackage per peer
device, keeping the last-resort one) → kcore creates the MLS group under the server's 128-bit id, checks each package
against its device certificate (I27) and returns the Welcome → `chat/send {kind: welcome}`. The peer joins only for the
group id its mailbox row names, with every member certified (I28). A 1:1 refuses every commit; when the peer's devices
change (recovery, removal) `chat/send` answers 409 `members_changed` and the client restarts the chat.

**Groups:** a group is a server room (members, admins). Its MLS group never changes members: every change
(add, remove, promote, leave, a member's device added, removed, recovered or disabled) makes a new MLS group with every
live device ("rekey": `group/rekey {room}` makes a new group only when the current one is stale, stuck without its
Welcome for 2 minutes, or unreadable on the caller's device (`broken`); otherwise it returns the current one). The
rekeyer's device sends the one Welcome and then the name (`meta`) inside MLS. A joiner checks that the Welcome holds
every device `dir/group` lists. A send to a group whose `ver` or device `stamp` no longer matches the room's gets 409
`members_changed` and the sender rekeys; a removed member gets 404. Group bodies are stored once with a reference per
device. Payload v2 inside MLS carries replies, reactions, delete-for-everyone, the name and 1:1 receipts; receipts,
reactions, deletes and renames are `quiet` (no push). Block is a server row that stops 1:1 delivery and group adds.

**Send:** kcore encrypts `{v, text, ts}` (≤ 4,000 characters, ≤ 12,288 bytes) → `account/chat/send {grpId, kind,
ciphertext}` → the Lambda checks membership and the device set and writes one mailbox row per recipient device, then
pings each recipient's WebSocket with `{"t":"mail"}` or, for a device of another account without one, sends an empty Web Push
. The open app polls `account/inbox` on each ping, with a 60 s safety timer (10 s without a socket), in one tab
(`navigator.locks`), never while hidden. The device decrypts, saves state, history and the processed id in one IndexedDB transaction, then
calls `account/ack` (which deletes the rows, I29). Groups send no commits.

**History:** the device keeps one kcore-sealed record per chat in IndexedDB (`kara/cache/v1`, I30, keyed by the
peer's account so a restart keeps it) until the chat is deleted, plus a sealed index (pins, processed ids, chat list,
archive state). Every change marks (chat, day) dirty. When the app goes to the background (at most every 15 minutes),
hourly, and at start, the device seals each dirty bundle of today or yesterday in kcore (the messages the server took
that day in full, plus that day's changes to older messages and every delete, without their text; padded to 1 KiB)
under the current archive epoch and sends it to `account/arc/put`; the server stores
it under the session's account and device. Once per index (a recovered or linked device, or wiped records) the device
pulls `arc/list` and `arc/get` and merges by message id. Epoch 0 is the archive key; a rotation (at recovery, when a
device finds itself alone after another was removed, and before approving a link) makes a random key, sealed with HPKE to the words-derived recovery
key and filed with `arc/key`; recovery gets these rows with the backup, and a link seals the whole ring to the new device.
No LRU: text history is small and stays on the device.

**Contacts:** opt-in from the chat list. Android uses the Contact Picker, iPhone and desktop a `.vcf`
file read in the page; only email addresses are used. The worker hashes each trimmed, lowercased address with SHA-256 →
`auth/contacts/match` (a session route in the auth Lambda, the only one that reads the pepper) HMACs each hash, looks up
`EM#`, returns `{acc, handle}` of active accounts other than the caller, stores nothing → the list opens a 1:1.

**Attachments ≤25 MB:** photos re-encoded on the device (JPEG ≤ 2,048 px) → sealed in kcore (fresh key, Padmé
padding, 1 MiB chunks) → `account/blob/put` checks the chat and limits and returns a 60 s presigned PUT bound to the size
→ the browser uploads the ciphertext to S3 → the key, fid, name, type and size go inside the MLS message → receivers
fetch 3 MiB parts through `account/blob/get` (membership checked, counted) → the worker opens them → JPEG/GIF inline
from a `blob:` URL, anything else saved as `application/octet-stream`.

**Calls:** every signal is an MLS application message (`t: 'call'`) sent with `account/chat/send` and woken
by the mail ping, so the server never sees an SDP, a fingerprint or a candidate. The caller sends `ring {c, video}`
(`ring: true`: the server sends each other device an "Incoming call" push whose body is the RFC 8291-encrypted
constant `{"t":"call"}`, TTL 45 s; rate-limited, never to blockers) → each device of the others rings for 45 s → the
device that answers sends `join` (its account's other devices stop ringing) → in each pair of devices in the call the
lower device id sends `offer {sdp}` `to` that one device, the other `answer`s (`to` sends are quiet and use their own
`call#` budget) → media flows peer to peer (DTLS-SRTP; Cloudflare TURN only when direct fails, credentials from
`account/turn`, 1 h) → once connected, the remote certificate's fingerprint must be the one in the SDP MLS carried, or
the call hangs up → `leave` ends a device's part. A mesh of ≤ 4 accounts; a 5th sees "Call is full". The worker hands
call messages to the UI and never puts them in history; they are dropped after 60 s by the server's clock (the `Date`
of API responses). `RTCPeerConnection` and `getUserMedia` live only in `frontend/src/call/rtc.ts`.

**Files >25 MB:** the sender's worker seals the file a 1 MiB piece at a time in the attachment format
(kcore `FileSealer`; the pieces joined are a sealed file), hashing each sealed piece; the pieces go to IndexedDB
(`kc-p2p`) and the manifest `pf {id, key, name, type, size, root}` goes in an MLS message (`root` = SHA-256 of the
piece hashes). A receiver taps Download (the size is shown, the storage estimate checked) → `pget {id}` to the chat
→ a device that holds the file serves it automatically (≤ 2 at a time, only to its own chat): `poffer` → `panswer` →
a data channel (STUN only, never TURN) → the hash list (checked against `root`), then pieces, ≤ 8 in flight, each
checked against its hash in the worker before it is stored → Save opens the pieces one at a time into a Blob. Stored
files expire after 30 days (≤ 4 GiB per device); a delete button removes them sooner. AWS stores nothing of the file.

**Link preview:** the sender's composer strips the link's fragment → `account/unfurl {url}` → the account
Lambda checks the session and limits and invokes `karachat-unfurl` → it fetches the page with SSRF guards (I8) and returns
`{t, d, s, img?}` → the sender re-encodes the image to ≤ 512 px JPEG and sends it as an encrypted file → the preview
goes inside the encrypted message. Receivers never fetch the link.

## 5. Security model (summary)

The rules are in [docs/security/invariants.md](docs/security/invariants.md). In short:
- The server sees ciphertext and metadata (who is in which group, when, and how big), never content.
- XSS would be a full compromise, so: strict CSP, Trusted Types, no `dangerouslySetInnerHTML`, no third-party code.
- The weakness of any web app: whoever serves the code can change it. See [Security and privacy](README.md#security-and-privacy).

## 6. Cost (ballpark, 50 people)

| Line | $/month |
|---|---|
| CloudFront, Lambda, DynamoDB (provisioned free tier), SSM, ACM, Route 53 records, Web Push, STUN, Cloudflare TURN ≤1,000 GB | 0 |
| API Gateway WebSocket | 0.30–0.70 |
| S3 (≈10 GB rolling, batched PUTs; attachments ≈0.10–0.15 realistic, worst case under the limits ≈0.74) | 0.30–0.65 |
| SES | ~0.01 |
| **Total** | **≈0.60–1.55** |
