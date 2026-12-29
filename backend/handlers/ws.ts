// ws Lambda: API Gateway WebSocket $connect, $disconnect and $default. A browser can't set headers on a
// WebSocket, so the session token rides in Sec-WebSocket-Protocol ("kc, <token>") and is checked in $connect: a
// connection without a live session never opens (no unauthenticated connection-minutes to bill). The server only ever
// sends {"t":"mail"}; clients send nothing, and any frame closes the connection (I31).
import type { APIGatewayProxyWebsocketEventV2 } from "aws-lambda";
import { deps } from "../lib/deps.ts";
import { requireDevice, window } from "../lib/handler.ts";
import { log } from "../lib/log.ts";
import { WS_TTL, dropConn } from "../lib/notify.ts";
import { nowSec } from "../lib/store.ts";

type Ev = APIGatewayProxyWebsocketEventV2 & { headers?: Record<string, string | undefined> };
const header = (e: Ev, name: string) => Object.entries(e.headers ?? {}).find(([k]) => k.toLowerCase() === name)?.[1];

export async function handler(event: Ev) {
  const t0 = Date.now();
  const { routeKey, connectionId: conn } = event.requestContext;
  let status = 200;
  let code: string | undefined;
  let headers: Record<string, string> | undefined;
  const fail = (s: number, c: string) => {
    status = s;
    code = c;
  };
  try {
    const db = await deps.store();
    if (routeKey === "$connect") {
      const origin = header(event, "origin");
      const [proto, token, extra] = (header(event, "sec-websocket-protocol") ?? "").split(",").map((s) => s.trim());
      const ctx = proto === "kc" && token && extra === undefined ? await requireDevice(token, db) : null;
      if (!origin || !(process.env.APP_ORIGIN ?? "").split(",").includes(origin)) fail(403, "forbidden");
      else if (!ctx) fail(401, "unauthorized");
      else if (!(await db.incr([window(`ws#${ctx.dev}`, 600, 60)]))) fail(429, "rate_limited");
      else {
        const old = await db.get({ pk: `DEV#${ctx.dev}`, sk: "CONN" });
        const expiresAt = nowSec() + WS_TTL;
        // Two plain puts (half the WCU of a transaction); TTL and $disconnect clean up a half-written pair.
        await db.put({ pk: `CONN#${conn}`, sk: "-", acc: ctx.acc, dev: ctx.dev, expiresAt });
        await db.put({ pk: `DEV#${ctx.dev}`, sk: "CONN", conn, expiresAt });
        // A revocation that ran between the check and the writes found no CONN row to close: check again (I31).
        if (!(await requireDevice(token!, db))) {
          await dropConn(db, conn);
          fail(401, "unauthorized");
        } else {
          if (old && old.conn !== conn) await deps.wsClose(String(old.conn)); // one connection per device
          headers = { "Sec-WebSocket-Protocol": "kc" };
        }
      }
    } else if (routeKey === "$disconnect") {
      await dropConn(db, conn);
    } else {
      fail(400, "bad_input");
      await deps.wsClose(conn);
    }
  } catch {
    fail(500, "internal");
  }
  log({ route: `ws/${routeKey.replace("$", "")}`, status, ...(code ? { code } : {}), ms: Date.now() - t0 });
  return headers ? { statusCode: status, headers } : { statusCode: status };
}
