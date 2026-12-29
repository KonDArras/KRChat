// The e2e fake backend (no dev environment). It runs the REAL auth/account/admin handlers on an in-memory store,
// with an outbox instead of SES, on http://localhost:8787. Vite proxies /api here; tests read codes and make
// invites through the /__test hooks. Never deployed.
import { generateKeyPairSync } from "node:crypto";
import { createServer, type IncomingMessage } from "node:http";
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { handler as account } from "../backend/handlers/account.ts";
import { handler as admin } from "../backend/handlers/admin.ts";
import { handler as auth } from "../backend/handlers/auth.ts";
import { handler as hello } from "../backend/handlers/hello.ts";
import { deps, MemoryBlobs } from "../backend/lib/deps.ts";
import { inviteId, newId } from "../backend/lib/kc.ts";
import { MemoryStore, nowSec } from "../backend/lib/store.ts";

process.env.RP_ID = "localhost";
process.env.APP_ORIGIN = "http://localhost:5173,http://localhost:4173";

const store = new MemoryStore();
// Dozens of test people in two browser projects share this server, so the limits "for everyone together" don't count here
// (per-account ones do). The unit tests cover them.
const incr = store.incr.bind(store);
store.incr = (counters) => incr(counters.filter((c) => !c.pk.endsWith("#all")));
const outbox = new Map<string, string>();
deps.store = async () => store;
const blobs = new MemoryBlobs();
deps.blobs = blobs; // history bundles and attachments in memory
// Attachments: a "presigned" PUT to /__blob/<key> on this server, which checks what S3 would (exact size, no overwrite).
const signed = new Map<string, number>();
deps.presign = async (key, size) => (signed.set(key, size), `/__blob/${key}`);
// Link previews: no internet here. Canned answers for example.com links; the URLs asked are recorded for the tests.
const unfurls: string[] = [];
const GIF = "R0lGODlhAQABAIAAAP8AAP///ywAAAAAAQABAAACAkQBADs="; // 1×1 red
deps.unfurl = async (u) => (unfurls.push(u), u.startsWith("https://example.com/") ? { t: "Example article", d: "A canned preview", s: "Example", img: GIF, mime: "image/gif" } : {});
const VAPID = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString();
deps.param = async (name: string) => (name === "VAPID_KEY_PARAM" ? VAPID : `fake-${name}`);
// No WebSocket or push service here: the app falls back to polling. Pushes are recorded for the tests.
deps.wsPost = async () => false;
deps.wsClose = async () => {};
const pushes: string[] = [];
deps.pushPost = async (endpoint) => (pushes.push(endpoint), 201);
deps.sendEmail = async (m) => void outbox.set(m.to, m.text);
deps.turn = async () => null; // no Cloudflare here: calls get STUN only (and connect on this machine directly)
deps.ipLimitScale = 100; // every browser here is 127.0.0.1

const lambdas: [string, (e: APIGatewayProxyEventV2) => Promise<APIGatewayProxyStructuredResultV2>][] = [
  ["/api/auth/", auth],
  ["/api/account/", account],
  ["/api/admin/", admin],
  ["/api/", hello],
];

const read = (req: IncomingMessage) =>
  new Promise<string>((ok) => {
    let b = "";
    req.on("data", (c: Buffer) => (b += c.toString("utf8")));
    req.on("end", () => ok(b));
  });

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const send = (status: number, body: string, type = "application/json") => res.writeHead(status, { "content-type": type }).end(body);
  if (url.pathname === "/__test/invite" && req.method === "POST") {
    const admin = (JSON.parse((await read(req)) || "{}") as { admin?: boolean }).admin === true;
    const token = newId();
    await store.put({ pk: `INV#${inviteId(token)}`, sk: "-", by: null, admin, expiresAt: nowSec() + 86_400 });
    return send(200, JSON.stringify({ token }));
  }
  if (url.pathname.startsWith("/__blob/") && req.method === "PUT") {
    const key = url.pathname.slice("/__blob/".length);
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    if (signed.get(key) !== body.length || Number(req.headers["content-length"]) !== body.length || req.headers["if-none-match"] !== "*") return send(403, "");
    if (blobs.objects.has(key)) return send(412, "");
    await blobs.put(key, body);
    return send(200, "");
  }
  if (url.pathname === "/__test/unfurls") return send(200, JSON.stringify(unfurls));
  if (url.pathname === "/__test/pushes") return send(200, JSON.stringify(pushes));
  if (url.pathname === "/__test/outbox") {
    const to = url.searchParams.get("to");
    const all = [...outbox].reverse().map(([k, v]) => `${k}\n${v}`).join("\n\n----\n\n"); // no ?to: every message, newest first
    return send(200, to === null ? all : (outbox.get(to) ?? ""), "text/plain; charset=utf-8");
  }
  const fn = lambdas.find(([p]) => url.pathname.startsWith(p))?.[1];
  if (!fn || req.method !== "POST") return send(404, '{"code":"not_found"}');
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers[k] = v;
  headers["x-origin-secret"] = "fake-ORIGIN_SECRET_PARAM"; // what CloudFront adds
  headers["cloudfront-viewer-address"] = "127.0.0.1:1";
  const r = await fn({ rawPath: url.pathname, body: await read(req), isBase64Encoded: false, headers } as unknown as APIGatewayProxyEventV2);
  send(r.statusCode ?? 500, String(r.body ?? ""));
}).listen(8787, "localhost");
