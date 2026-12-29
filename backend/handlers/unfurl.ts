// The unfurl Lambda (I8): no Function URL; only the account Lambda invokes it, after the session check
// and the limits. Its role can write logs and nothing else. It never throws: Node's DNS, TLS and HTTP errors name the
// host, and a thrown error would reach the runtime's log and the caller. The log line is {route, status, code, ms}.
import { log } from "../lib/log.ts";
import { Refused, unfurl } from "../lib/unfurl.ts";

export const handler = async (event: unknown): Promise<object> => {
  const t0 = Date.now();
  let out: object | null = null;
  let code = "none";
  try {
    const url = (event as { url?: unknown } | null)?.url;
    if (typeof url === "string" && url.length <= 1000) out = await unfurl(url);
  } catch (e) {
    code = e instanceof Refused ? e.code : "failed";
  }
  log({ route: "unfurl", status: out ? 200 : 404, ...(out ? {} : { code }), ms: Date.now() - t0 });
  return out ?? {};
};
