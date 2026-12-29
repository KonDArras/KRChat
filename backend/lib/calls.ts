// Calls and P2P files. The server's only part besides carrying MLS messages: ICE servers. STUN always;
// Cloudflare TURN credentials (1 h) while the account's and everyone's monthly grants last.
import { IceServer, IceUrl, type TurnReq } from "../../shared/calls.ts";
import { deps } from "./deps.ts";
import { ok, window, type Ctx } from "./handler.ts";
import { getSettings } from "./settings.ts";

const MONTH = 30 * 86_400;
/** Grants per account and for everyone per 30 days: ≈ 1.4 GB an hour of relayed video keeps the worst case in the free tier. */
export const TURN = { acc: 30, all: 300, hour: 20 };
export const STUN = { urls: ["stun:stun.cloudflare.com:3478"] };

/** Cloudflare's answer, cleaned: valid entries only, and no port 53 (browsers time out on it; Cloudflare's advice). */
function iceOf(r: unknown) {
  const list = (r as { iceServers?: unknown })?.iceServers;
  const out = [];
  for (const s of Array.isArray(list) ? list : [list]) {
    if (!s || typeof s !== "object") continue;
    const urls = [(s as { urls?: unknown }).urls].flat().filter((u) => IceUrl.safeParse(u).success && !/:53(\?|$)/.test(u as string));
    const p = IceServer.safeParse({ ...s, urls });
    if (p.success && p.data.username && p.data.credential) out.push(p.data);
  }
  return out.slice(0, 3);
}

async function turn(_: typeof TurnReq._output, __: unknown, c: Ctx) {
  const db = await deps.store();
  // The generic per-account window still applies (this route counts itself), then the TURN grants.
  if (!(await db.incr([window(`acc#${c.acc}`, 600, 120), window(`turnh#${c.acc}`, 3600, TURN.hour)]))) return ok({ ice: [STUN] });
  let ice: ReturnType<typeof iceOf> = [];
  if (!(await getSettings(db)).relay) return ok({ ice: [STUN] }); // the admin turned the relay off
  try {
    const r = await deps.turn();
    if (r === null) return ok({ ice: [STUN] }); // no Cloudflare key yet: direct connections only
    if (deps.turnGrants && !(await db.incr([window(`turn#${c.acc}`, MONTH, TURN.acc), window("turn#all", MONTH, TURN.all)]))) return ok({ ice: [STUN] });
    ice = iceOf(r);
  } catch {
    /* Cloudflare down: STUN only, the call may still connect directly */
  }
  return ok({ ice: [STUN, ...ice] });
}

export const callRoutes = { turn };
