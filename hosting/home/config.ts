// The home server's settings and secrets, in <data>/config.json and <data>/secrets.json, mode 600. The secrets
// are made once on this machine and never printed. Losing or changing the peppers orphans every account's email.
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

export const Domain = z.string().max(253).regex(/^(?=.*[a-z])([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/, "domain");
const line = (max: number) => z.string().min(1).max(max).regex(/^[^\r\n]+$/);
export const Config = z
  .object({ smtpHost: line(253), smtpPort: z.number().int().min(1).max(65_535), smtpUser: line(320), smtpPass: line(1024), mailFrom: line(320).email() })
  .strict();
export type Config = z.infer<typeof Config>;

function save(path: string, value: unknown) {
  writeFileSync(`${path}.new`, JSON.stringify(value), { mode: 0o600 });
  renameSync(`${path}.new`, path);
}
const load = (path: string): unknown => {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e; // a damaged secrets file must never be replaced by new secrets
  }
};

export function loadSecrets(dir: string): Record<string, string> {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, "secrets.json");
  const have = load(path) as Record<string, string> | undefined;
  if (have) return have;
  const r = () => randomBytes(48).toString("base64url");
  const made = {
    ORIGIN_SECRET_PARAM: r(),
    SESSION_KEY_PARAM: r(),
    PEPPER_PARAM: r(),
    RL_PEPPER_PARAM: r(),
    UPLOAD_KEY: r(),
    VAPID_KEY_PARAM: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
  };
  save(path, made);
  return made;
}
/** Only for a restore into an empty folder: the old server's secrets, so every account and email still matches. */
export function saveSecrets(dir: string, s: Record<string, string>) {
  for (const k of ["ORIGIN_SECRET_PARAM", "SESSION_KEY_PARAM", "PEPPER_PARAM", "RL_PEPPER_PARAM", "UPLOAD_KEY", "VAPID_KEY_PARAM"]) if (!s[k]) throw new Error("no_secret");
  save(join(dir, "secrets.json"), s);
}
export const loadConfig = (dir: string): Config | undefined => {
  const c = load(join(dir, "config.json"));
  return c === undefined ? undefined : Config.parse(c);
};
export function saveConfig(dir: string, c: unknown) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  save(join(dir, "config.json"), Config.parse(c));
}
