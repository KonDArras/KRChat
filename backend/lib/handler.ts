import { createHash, timingSafeEqual } from "node:crypto";
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { log } from "./log.ts";
import { DEFAULT_MAX_BODY, ROUTES, type Route } from "./registry.ts";
import { deps } from "./deps.ts";
import { readSession, rlHash } from "./kc.ts";
import { nowSec, type Item, type Store } from "./store.ts";

export type Out = { status: number; body: unknown };
/** The caller of a session or admin route: token checked, account and device read from the database (I5). */
export type Ctx = { acc: string; dev: string; gen: number; profile: Item };
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- each handler narrows input with its route's schema
type Fn = (input: any, event: APIGatewayProxyEventV2, ctx: Ctx) => Promise<Out>;
export const err = (status: number, code: string): Out => ({ status, body: { code } });
export const ok = (body: unknown = { ok: true }): Out => ({ status: 200, body });

/** Token -> live account (status active, same generation) and live device row, or null. Never trusts the token alone. */
export async function requireDevice(token: unknown, store?: Store): Promise<Ctx | null> {
  if (typeof token !== "string") return null;
  const c = await readSession(token);
  if (!c) return null;
  const db = store ?? (await deps.store());
  const [profile, device] = await Promise.all([
    db.get({ pk: `ACC#${c.acc}`, sk: "PROFILE" }),
    db.get({ pk: `ACC#${c.acc}`, sk: `DEV#${c.dev}` }),
  ]);
  if (!profile || !device || profile.status !== "active" || profile.gen !== c.gen) return null;
  return { acc: c.acc, dev: c.dev, gen: c.gen, profile };
}

// Viewer IP from CloudFront-Viewer-Address ("ip:port"), trusted only after the origin-secret check; X-Forwarded-For is
// never read. IPv4 /32 or IPv6 /64, kept only as an HMAC (I7).
export function ipPrefix(header: unknown): string {
  if (typeof header !== "string" || header.length > 64) return "none";
  const ip = header.slice(0, header.lastIndexOf(":")).toLowerCase();
  if (!ip.includes(":")) return ip || "none";
  const [head = "", tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  return groups.slice(0, 4).map((g) => g.padStart(4, "0")).join(":");
}

// First line of defence against floods, before any DynamoDB write: 30 per minute per IP, per container.
const memHits = new Map<string, { n: number; t: number }>();
function memLimit(ip: string): boolean {
  const now = Date.now();
  if (memHits.size > 10_000) memHits.clear(); // ponytail: crude bound on container memory
  const e = memHits.get(ip);
  if (!e || now - e.t > 60_000) return memHits.set(ip, { n: 1, t: now }), true;
  return ++e.n <= 30 * deps.ipLimitScale;
}

/** Window counters keyed by window start, so a counter never outlives its window (TTL = window, I4). */
export function window(name: string, seconds: number, limit: number, by = 1) {
  return { pk: `RL#${name}`, sk: String(Math.floor(nowSec() / seconds)), limit, ttl: seconds, by };
}

async function rateLimited(route: string, cfg: Route, event: APIGatewayProxyEventV2, ctx: Ctx | undefined): Promise<boolean> {
  if (route === "hello") return false;
  const db = await deps.store();
  if (cfg.own) return false; // the handler counts
  if (cfg.auth !== "public") return !(await db.incr([window(`acc#${ctx!.acc}`, 600, cfg.auth === "admin" ? 60 : 120)]));
  const ip = await rlHash(ipPrefix(event.headers?.["cloudfront-viewer-address"]));
  if (!memLimit(ip)) return true;
  const s = deps.ipLimitScale;
  const counters = [window(`ip#${ip}`, 600, 60 * s)];
  if (cfg.ipHour) counters.push(window(`ip#${route}#${ip}`, 3600, cfg.ipHour * s));
  return !(await db.incr(counters));
}

const HEADERS = {
  "content-type": "application/json",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

// Byte length of the decoded body, without decoding (base64-aware).
function bodyBytes(e: APIGatewayProxyEventV2): number {
  const b = e.body;
  if (!b) return 0;
  if (!e.isBase64Encoded) return Buffer.byteLength(b);
  const pad = b.endsWith("==") ? 2 : b.endsWith("=") ? 1 : 0;
  return Math.floor((b.length * 3) / 4) - pad;
}

const sha = (s: string) => createHash("sha256").update(s).digest();

export function wrap(
  route: string,
  fn: Fn,
  routes: Record<string, Route> = ROUTES,
  getSecret: () => Promise<string> = () => deps.param("ORIGIN_SECRET_PARAM"),
) {
  return async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> => {
    const t0 = Date.now();
    const cfg: Route | undefined = Object.hasOwn(routes, route) ? routes[route] : undefined;
    let status = 500;
    let body: unknown = { code: "internal" };
    let logCode: string | undefined;
    let ctx: Ctx | undefined;
    try {
      // Origin secret check comes first, before anything reads the body.
      let secret: string | undefined;
      try {
        secret = await getSecret();
      } catch {
        logCode = "secret_unavailable"; // fail closed
      }
      const sent = event.headers?.["x-origin-secret"];
      if (secret === undefined) {
        status = 500;
      } else if (typeof sent !== "string" || !timingSafeEqual(sha(sent), sha(secret))) {
        status = 403;
        body = { code: "forbidden" };
      } else if (!cfg) {
        status = 404;
        body = { code: "not_found" };
      } else if (bodyBytes(event) > (cfg.maxBody ?? DEFAULT_MAX_BODY)) {
        status = 413;
        body = { code: "too_large" };
      } else if (cfg.auth !== "public" && !(ctx = (await requireDevice(event.headers?.["x-kc-session"])) ?? undefined)) {
        status = 401;
        body = { code: "unauthorized" };
      } else if (cfg.auth === "admin" && ctx!.profile.isAdmin !== true) {
        status = 403;
        body = { code: "forbidden" };
      } else if (await rateLimited(route, cfg, event, ctx)) {
        status = 429;
        body = { code: "rate_limited" };
      } else {
        let input: unknown = undefined;
        let ok = true;
        if (cfg.schema) {
          try {
            const raw = event.isBase64Encoded
              ? Buffer.from(event.body ?? "", "base64").toString("utf8")
              : (event.body ?? "");
            const r = cfg.schema.safeParse(JSON.parse(raw));
            if (r.success) input = r.data;
            else ok = false;
          } catch {
            ok = false;
          }
        }
        if (!ok) {
          status = 400;
          body = { code: "bad_input" };
        } else {
          const out = await fn(input, event, ctx!);
          status = out.status;
          body = out.body;
        }
      }
    } catch {
      status = 500;
      body = { code: "internal" };
    }
    const code = logCode ?? (body as { code?: string } | null)?.code;
    log({ route: cfg ? route : `${route.split("/")[0]}/unknown`, status, ...(code ? { code } : {}), ms: Date.now() - t0 });
    return { statusCode: status, headers: HEADERS, body: JSON.stringify(body) };
  };
}

/** One Lambda, several routes: /api/<lambda>/<path> -> ROUTES["<lambda>/<path>"]. */
export function router(lambda: string, fns: Record<string, Fn>) {
  const prefix = `/api/${lambda}/`;
  return (event: APIGatewayProxyEventV2) => {
    const path = event.rawPath ?? "";
    const sub = path.startsWith(prefix) ? path.slice(prefix.length) : "";
    const fn = Object.hasOwn(fns, sub) ? fns[sub]! : async () => err(404, "not_found");
    return wrap(`${lambda}/${sub}`, fn)(event);
  };
}
