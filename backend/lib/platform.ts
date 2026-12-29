// What the application needs from wherever it is hosted. The routes, rules and crypto never know which platform
// they run on: AWS implements this in backend/platform/aws.ts, a home server in hosting/home/platform.ts.
import type { Store } from "./store.ts";

export type Mail = { to: string; subject: string; text: string; html: string };

/** Object storage, for history bundles under `arc/` and attachments under `f/`. Keys are made by the server. */
export interface Blobs {
  put(key: string, body: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array | undefined>;
  /** `len` bytes from `start` (attachments), or undefined when the object is missing. */
  range(key: string, start: number, len: number): Promise<Uint8Array | undefined>;
  /** Every key under the prefix (paged), at most `max`. */
  list(prefix: string, max: number): Promise<string[]>;
  del(keys: string[]): Promise<void>;
}

export interface Platform {
  store(): Promise<Store>;
  /** A secret by its env-style name (SESSION_KEY_PARAM, PEPPER_PARAM...); throws when it is missing. */
  param(name: string): Promise<string>;
  blobs: Blobs;
  sendEmail(m: Mail): Promise<void>;
  /** Sends one frame to a WebSocket connection; false when it is gone. */
  wsPost(conn: string, data: string): Promise<boolean>;
  wsClose(conn: string): Promise<void>;
  /** A URL that takes one PUT of exactly `size` bytes to `key` for 60 s and never overwrites (I12). */
  presign(key: string, size: number): Promise<string>;
  /** Link preview, isolated from the store and the secrets. The caller parses the answer. */
  unfurl(url: string): Promise<unknown>;
}
