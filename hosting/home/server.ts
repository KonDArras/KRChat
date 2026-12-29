// KaraChat on a home server: one process that serves the app, runs the same route handlers as the AWS Lambdas,
// and keeps everything in one data folder. Caddy sits in front for HTTPS and is the only thing that can reach it.
import { randomBytes } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, join, relative, sep } from "node:path";
import type { Duplex } from "node:stream";
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import nodemailer from "nodemailer";
import { WebSocketServer, type WebSocket } from "ws";
import { handler as account } from "../../backend/handlers/account.ts";
import { handler as admin } from "../../backend/handlers/admin.ts";
import { handler as auth } from "../../backend/handlers/auth.ts";
import { handler as hello } from "../../backend/handlers/hello.ts";
import { handler as unfurl } from "../../backend/handlers/unfurl.ts";
import { handler as wsHandler } from "../../backend/handlers/ws.ts";
import { deps } from "../../backend/lib/deps.ts";
import { inviteId, newId } from "../../backend/lib/kc.ts";
import { log } from "../../backend/lib/log.ts";
import { WS_TTL } from "../../backend/lib/notify.ts";
import type { Mail } from "../../backend/lib/platform.ts";
import { nowSec, type Store } from "../../backend/lib/store.ts";
import { csp } from "../../frontend/csp.ts";
import { makeBackup, newCode } from "./backup.ts";
import { DiskBlobs } from "./blobs.ts";
import { loadConfig, loadSecrets } from "./config.ts";
import { SqliteStore } from "./sqlite.ts";
import { turnServers } from "./turn.ts";

const MAX_BODY = 600_000; // above the largest route limit (530,000); wrap() enforces each route's own
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".wasm": "application/wasm",
  ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".webmanifest": "application/manifest+json", ".json": "application/json", ".txt": "text/plain; charset=utf-8",
};

export type Options = { dir: string; site: string; domain: string; turnSecret?: string; sendEmail?: (m: Mail) => Promise<void> };

/** The first (admin) invite, as scripts/bootstrap-admin.sh makes it on AWS: single use, 24 hours, stored as a hash (I24). */
export async function adminInvite(store: Store, domain: string) {
  const token = newId();
  await store.put({ pk: `INV#${inviteId(token)}`, sk: "-", by: null, admin: true, expiresAt: nowSec() + 86_400 }, true);
  return `https://${domain}/#/invite/${token}`;
}

export function mailer(dir: string) {
  return async (m: Mail) => {
    const c = loadConfig(dir);
    if (!c) throw new Error("no_mail_config");
    await nodemailer
      .createTransport({ host: c.smtpHost, port: c.smtpPort, secure: c.smtpPort === 465, requireTLS: c.smtpPort !== 465, auth: { user: c.smtpUser, pass: c.smtpPass }, connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 15_000, disableFileAccess: true, disableUrlAccess: true })
      .sendMail({ from: c.mailFrom, to: { name: "", address: m.to }, subject: m.subject, text: m.text, html: m.html });
  };
}

/** The built app, read once at start: only these exact paths exist, so no request path ever touches the disk. */
function loadSite(root: string) {
  const files = new Map<string, { body: Buffer; type: string; cache: string }>();
  for (const d of readdirSync(root, { recursive: true, withFileTypes: true })) {
    if (!d.isFile()) continue;
    const full = join(d.parentPath, d.name);
    const path = "/" + relative(root, full).split(sep).join("/");
    files.set(path, { body: readFileSync(full), type: TYPES[extname(d.name)] ?? "application/octet-stream", cache: path.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache" });
  }
  const index = files.get("/index.html");
  if (!index) throw new Error("no_site");
  return files.set("/", index);
}

export async function start(o: Options, port: number, host?: string): Promise<{ server: Server; store: SqliteStore; stop: () => Promise<void> }> {
  const secrets = loadSecrets(o.dir);
  const store = new SqliteStore(join(o.dir, "karachat.db"));
  const blobs = new DiskBlobs(join(o.dir, "blobs"), secrets.UPLOAD_KEY!);
  const site = loadSite(o.site);
  const origin = `https://${o.domain}`;
  process.env.RP_ID = o.domain;
  process.env.APP_ORIGIN = origin;

  // One entry per open socket. `ws` is unset between the session check and the end of the handshake; a ping then waits.
  const conns = new Map<string, { ws?: WebSocket; queued?: string; closed?: true }>();
  Object.assign(deps, {
    store: async () => store,
    param: async (name: string) => {
      const v = Object.hasOwn(secrets, name) ? secrets[name] : undefined;
      if (!v) throw new Error("no_param");
      return v;
    },
    blobs,
    sendEmail: o.sendEmail ?? mailer(o.dir),
    presign: async (key: string, size: number) => blobs.sign(key, size),
    // Our own relay: nothing to pay per call, so no monthly grants.
    turn: async () => (o.turnSecret ? turnServers(o.turnSecret, o.domain) : null),
    relayReady: async () => !!o.turnSecret,
    turnGrants: false,
    backup: { newCode, make: async (code: string) => makeBackup(store, o.dir, o.domain, code) },
    unfurl: (url: string) => unfurl({ url }),
    wsPost: async (id: string, data: string) => {
      const c = conns.get(id);
      if (!c || c.closed) return false;
      if (c.ws) c.ws.send(data);
      else c.queued = data;
      return true;
    },
    wsClose: async (id: string) => {
      const c = conns.get(id);
      if (!c) return;
      c.closed = true;
      c.ws?.close();
    },
  } satisfies Partial<typeof deps>);

  const headers = {
    "content-security-policy": csp({ dev: false, home: o.domain }),
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
  };
  const routes: [string, (e: APIGatewayProxyEventV2) => Promise<APIGatewayProxyStructuredResultV2>][] = [
    ["/api/auth/", auth],
    ["/api/account/", account],
    ["/api/admin/", admin],
    ["/api/", hello],
  ];

  async function api(req: IncomingMessage, res: ServerResponse, path: string) {
    const fn = routes.find(([p]) => path.startsWith(p))![1];
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      if ((size += (c as Buffer).length) > MAX_BODY) return void res.writeHead(413, { "content-type": "application/json", connection: "close" }).end('{"code":"too_large"}');
      chunks.push(c as Buffer);
    }
    // Only these reach a handler, as on CloudFront. The client's address comes from Caddy, which overwrites any sent by a client.
    const one = (h: string) => (typeof req.headers[h] === "string" ? { [h]: req.headers[h] } : {});
    const event = {
      rawPath: path,
      body: Buffer.concat(chunks).toString("utf8"),
      isBase64Encoded: false,
      headers: { ...one("content-type"), ...one("x-kc-session"), "x-origin-secret": secrets.ORIGIN_SECRET_PARAM, "cloudfront-viewer-address": `${String(req.headers["x-kc-client-ip"] ?? "none")}:0` },
    } as unknown as APIGatewayProxyEventV2;
    const r = await fn(event);
    res.writeHead(r.statusCode ?? 500, r.headers as Record<string, string>).end(String(r.body ?? ""));
  }

  const server = createServer((req, res) => {
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    void (async () => {
      const url = new URL(req.url ?? "/", origin);
      const path = url.pathname;
      if (path.startsWith("/api/")) {
        if (req.method === "POST") return api(req, res, path);
        return void res.writeHead(405, { allow: "POST" }).end();
      }
      if (path.startsWith("/blob/")) {
        const status = req.method === "PUT" ? await blobs.upload(url, req.headers, req) : 405;
        return void res.writeHead(status, status === 200 ? {} : { connection: "close" }).end();
      }
      const f = site.get(path);
      if (!f || (req.method !== "GET" && req.method !== "HEAD")) return void res.writeHead(404, { "content-type": "text/plain" }).end("Not found");
      res.writeHead(200, { "content-type": f.type, "cache-control": f.cache, "content-length": f.body.length }).end(req.method === "HEAD" ? undefined : f.body);
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
  });

  // ---- the mail-ping socket (I31): the same $connect / $disconnect / $default handler as API Gateway calls ----
  const wss = new WebSocketServer({ noServer: true, maxPayload: 1024, handleProtocols: () => "kc" });
  const event = (routeKey: string, connectionId: string, h: IncomingMessage["headers"] = {}) =>
    wsHandler({ requestContext: { routeKey, connectionId }, headers: h } as unknown as Parameters<typeof wsHandler>[0]);
  async function upgrade(req: IncomingMessage, socket: Duplex, head: Buffer) {
    const refuse = (status: number) => socket.end(`HTTP/1.1 ${status} Refused\r\nConnection: close\r\n\r\n`);
    if (new URL(req.url ?? "/", origin).pathname !== "/ws") return refuse(404);
    const id = randomBytes(16).toString("base64url");
    const conn: { ws?: WebSocket; queued?: string; closed?: true } = {};
    conns.set(id, conn);
    let done = false;
    const gone = () => {
      if (done) return;
      done = true;
      conns.delete(id);
      void event("$disconnect", id);
    };
    socket.once("close", gone);
    const r = await event("$connect", id, req.headers);
    if (r.statusCode !== 200) {
      done = true;
      conns.delete(id);
      return refuse(r.statusCode);
    }
    if (socket.destroyed) return gone();
    wss.handleUpgrade(req, socket, head, (ws) => {
      conn.ws = ws;
      let alive = true;
      ws.on("pong", () => (alive = true));
      ws.on("error", () => ws.terminate());
      ws.on("message", () => void event("$default", id)); // any client frame closes the connection
      const beat = setInterval(() => {
        if (!alive) return ws.terminate();
        alive = false;
        ws.ping();
      }, 30_000);
      const end = setTimeout(() => ws.close(), (WS_TTL - 60) * 1000); // before its row expires
      ws.on("close", () => (clearInterval(beat), clearTimeout(end), gone()));
      if (conn.closed) ws.close();
      else if (conn.queued) ws.send(conn.queued);
    });
  }
  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    upgrade(req, socket, head).catch(() => socket.destroy());
  });

  // ---- retention (I4): what the DynamoDB TTL and the S3 lifecycle do ----
  const sweep = async () => {
    const t0 = Date.now();
    let status = 200;
    try {
      store.sweep();
      await blobs.sweep();
    } catch {
      status = 500;
    }
    log({ route: "sweep", status, ms: Date.now() - t0 });
  };
  await sweep();
  const timer = setInterval(() => void sweep(), 3_600_000);

  await new Promise<void>((ok, no) => server.once("error", no).listen(port, host, ok));
  return {
    server,
    store,
    stop: async () => {
      clearInterval(timer);
      for (const c of wss.clients) c.terminate();
      server.closeAllConnections();
      await new Promise<void>((ok) => server.close(() => ok()));
      store.close();
    },
  };
}
