// Everything the routes touch outside themselves, in one object the unit tests, the e2e fake backend (e2e/fake-api.ts)
// and the home server (hosting/home/) replace. The default platform is AWS.
import { awsPlatform } from "../platform/aws.ts";
import type { Blobs, Platform } from "./platform.ts";
export type { Blobs, Mail } from "./platform.ts";

/** The in-memory bucket for unit tests and the e2e fake backend. */
export class MemoryBlobs implements Blobs {
  readonly objects = new Map<string, Uint8Array>();
  async put(key: string, body: Uint8Array) {
    this.objects.set(key, new Uint8Array(body));
  }
  async get(key: string) {
    return this.objects.get(key);
  }
  async range(key: string, start: number, len: number) {
    return this.objects.get(key)?.slice(start, start + len);
  }
  async list(prefix: string, max: number) {
    return [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort().slice(0, max);
  }
  async del(keys: string[]) {
    for (const k of keys) this.objects.delete(k);
  }
}

/** Everything a hosting target provides (backend/platform/aws.ts by default; hosting/home/ replaces it), plus what is the same everywhere. */
export const deps = {
  ...(awsPlatform as Platform),
  /** An empty Web Push POST (no body); returns the HTTP status. The endpoint host is allowlisted by the schema. */
  async pushPost(endpoint: string, headers: Record<string, string>, body?: Buffer): Promise<number> {
    const r = await fetch(endpoint, {
      method: "POST",
      headers: { ...headers, "Content-Length": String(body?.length ?? 0) },
      ...(body ? { body: new Uint8Array(body) } : {}),
      redirect: "error",
      signal: AbortSignal.timeout(2000),
    });
    return r.status;
  },
  /**
   * Cloudflare TURN credentials for 1 h, with the key id and API token from SSM (`TURN_PARAM`, JSON
   * `{"id","token"}`). Null while the parameter still holds its placeholder; throws when Cloudflare fails.
   */
  async turn(): Promise<unknown> {
    let cfg: { id?: unknown; token?: unknown };
    try {
      cfg = JSON.parse(await deps.param("TURN_PARAM")) as typeof cfg;
    } catch {
      return null;
    }
    if (typeof cfg.id !== "string" || typeof cfg.token !== "string" || !/^[a-f0-9]{32}$/.test(cfg.id)) return null;
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${cfg.id}/credentials/generate-ice-servers`, {
      method: "POST",
      headers: { authorization: `Bearer ${cfg.token}`, "content-type": "application/json" },
      body: JSON.stringify({ ttl: 3600 }),
      redirect: "error",
      signal: AbortSignal.timeout(3000),
    });
    if (!r.ok) throw new Error(`turn_${r.status}`);
    return r.json();
  },
  /** Whether this server has a relay for calls. Null on AWS: the admin Lambda may not read that key (I11), so it can't tell. */
  relayReady: async (): Promise<boolean | null> => null,
  /** Backups from the Admin page (I59). Null on AWS serverless, where the database is not in one file. */
  backup: null as { newCode: () => string; make: (code: string) => Promise<Uint8Array> } | null,
  /** Monthly TURN grants protect Cloudflare's free tier; a home server's own relay has none. */
  turnGrants: true as boolean,
  /** recover/start answers no faster than this, account or not (timing must not reveal an account). Tests lower it. */
  recoverMinMs: 1500,
  /** Multiplies per-IP limits only. 1 in production; the e2e fake raises it (every browser there is 127.0.0.1). */
  ipLimitScale: 1,
};
