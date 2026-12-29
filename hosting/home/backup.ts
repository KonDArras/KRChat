// The admin's backup: one encrypted file with what a new server needs so that nobody signs up again (I59). It holds
// accounts, devices, friendships, group member lists, the server's secrets and the mail settings. Messages, files and
// history bundles are never in it, so a kept backup can't outlive the 30-day limit (I4): the app starts each chat's
// encryption afresh when the server doesn't know the chat, and devices keep their own history.
//
// File: "KCBACKUP1" ‖ salt (16) ‖ IV (12) ‖ AES-256-GCM(gzip(JSON)) ‖ tag (16), key = scrypt(code, salt), AAD = the first 9 bytes.
import { createCipheriv, createDecipheriv, randomBytes, randomInt, scryptSync } from "node:crypto";
import { existsSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { z } from "zod";
import { nowSec, type Item } from "../../backend/lib/store.ts";
import { Config, Domain, loadConfig, loadSecrets, saveConfig, saveSecrets } from "./config.ts";
import { SqliteStore } from "./sqlite.ts";

const MAGIC = Buffer.from("KCBACKUP1");
const HEAD = MAGIC.length + 16 + 12;
const MAX = 512 * 1024 * 1024; // unpacked
const GROUP_TTL = 30 * 86_400;
// 20 characters without look-alikes (no 0 O 1 I L U): 98 bits.
const ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

const Row = z.object({ pk: z.string().min(1), sk: z.string().min(1), expiresAt: z.number().optional() }).passthrough();
const Body = z.object({ v: z.literal(1), at: z.number(), domain: Domain, secrets: z.record(z.string(), z.string()), config: Config.nullable(), rows: z.array(Row) }).strict();

/** main.ts prints an error's code and nothing else. */
const fail = (code: string) => Object.assign(new Error(code), { code });

export const newCode = () => Array.from({ length: 5 }, () => Array.from({ length: 4 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("")).join("-");
/** What a person typed: case, spaces and dashes don't matter. */
const plain = (code: string) => code.toUpperCase().replace(/[^0-9A-Z]/g, "");
const key = (code: string, salt: Uint8Array) => scryptSync(plain(code), salt, 32, { N: 32_768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });

const isGroup = (r: Item) => r.pk.startsWith("ROOM#") || (r.pk.startsWith("ACC#") && r.sk.startsWith("ROOM#"));
/** Rows that never expire (accounts, devices, friendships, settings), and who is in which group. Everything else that
 *  expires is content, a key package, a limit or a login in progress, and stays out. */
export const keeps = (r: Item) => r.expiresAt === undefined || isGroup(r);

export function makeBackup(store: SqliteStore, dir: string, domain: string, code: string): Uint8Array {
  const body = { v: 1, at: nowSec(), domain, secrets: loadSecrets(dir), config: loadConfig(dir) ?? null, rows: store.all().filter(keeps) };
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key(code, salt), iv).setAAD(MAGIC);
  return Buffer.concat([MAGIC, salt, iv, c.update(gzipSync(JSON.stringify(body))), c.final(), c.getAuthTag()]);
}

function open(file: Uint8Array, code: string) {
  const f = Buffer.from(file);
  if (f.length < HEAD + 16 || !f.subarray(0, MAGIC.length).equals(MAGIC)) throw fail("not_a_backup");
  const d = createDecipheriv("aes-256-gcm", key(code, f.subarray(MAGIC.length, MAGIC.length + 16)), f.subarray(MAGIC.length + 16, HEAD), { authTagLength: 16 })
    .setAAD(MAGIC)
    .setAuthTag(f.subarray(-16));
  const packed = Buffer.concat([d.update(f.subarray(HEAD, -16)), d.final()]); // throws on a wrong code or a changed byte
  return Body.parse(JSON.parse(gunzipSync(packed, { maxOutputLength: MAX }).toString("utf8")));
}

/** Fills an empty data folder from a backup and returns the domain it belongs to. Never touches a server that has data. */
export async function restoreBackup(file: Uint8Array, code: string, dir: string): Promise<string> {
  const db = join(dir, "karachat.db");
  if (existsSync(db) || existsSync(join(dir, "secrets.json"))) throw fail("has_data");
  const b = open(file, code);
  const tmp = join(dir, "restore.db");
  for (const end of ["", "-wal", "-shm"]) rmSync(tmp + end, { force: true });
  const store = new SqliteStore(tmp);
  try {
    // A group's row slides 30 days from the last message; the time the server was away doesn't count against it.
    store.load(b.rows.filter(keeps).map((r) => (r.expiresAt === undefined ? r : { ...r, expiresAt: nowSec() + GROUP_TTL })));
  } finally {
    store.close(); // folds the write-ahead log into the one file
  }
  if (b.config) saveConfig(dir, b.config);
  saveSecrets(dir, b.secrets);
  renameSync(tmp, db);
  return b.domain;
}
