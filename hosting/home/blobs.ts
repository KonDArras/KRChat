// Object storage on the home server's disk: ciphertext files under <dir>/arc and <dir>/f. Keys are made by the
// server; they are still checked here, so no key can leave the folder.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createWriteStream } from "node:fs";
import { link, mkdir, open, readFile, readdir, rename, rm, rmdir, stat, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";
import type { Blobs } from "../../backend/lib/platform.ts";

const DAY = 86_400_000;
/** The S3 lifecycle, by prefix (I38, I43). */
const KEEP: Record<string, number> = { arc: 28 * DAY, f: 29 * DAY };
const KEY = /^(arc|f)(\/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$/;
const missing = (e: unknown) => (e as NodeJS.ErrnoException).code === "ENOENT" || (e as NodeJS.ErrnoException).code === "ENOTDIR";

export class DiskBlobs implements Blobs {
  constructor(
    private dir: string,
    private secret: string,
  ) {}
  private path(key: string) {
    if (key.length > 512 || !KEY.test(key)) throw new Error("bad_key");
    return join(this.dir, key);
  }
  private async temp() {
    await mkdir(join(this.dir, "tmp"), { recursive: true, mode: 0o700 });
    return join(this.dir, "tmp", randomBytes(16).toString("hex"));
  }

  /** Moves a finished file into its folder; again if the sweep removed the empty folder in between. */
  private async place(tmp: string, p: string, move: typeof rename) {
    for (let n = 0; ; n++) {
      await mkdir(dirname(p), { recursive: true, mode: 0o700 });
      try {
        return await move(tmp, p);
      } catch (e) {
        if (n === 3 || !missing(e)) throw e;
      }
    }
  }

  async put(key: string, body: Uint8Array) {
    const p = this.path(key);
    const tmp = await this.temp();
    await writeFile(tmp, body, { mode: 0o600 });
    await this.place(tmp, p, rename);
  }
  async get(key: string) {
    try {
      return new Uint8Array(await readFile(this.path(key)));
    } catch (e) {
      if (missing(e)) return undefined;
      throw e;
    }
  }
  async range(key: string, start: number, len: number) {
    let f;
    try {
      f = await open(this.path(key), "r");
    } catch (e) {
      if (missing(e)) return undefined;
      throw e;
    }
    try {
      const size = (await f.stat()).size;
      if (start >= size) return undefined; // S3 answers InvalidRange
      const out = Buffer.alloc(Math.min(len, size - start));
      const { bytesRead } = await f.read(out, 0, out.length, start);
      return new Uint8Array(out.subarray(0, bytesRead));
    } finally {
      await f.close();
    }
  }
  /** Every file under a prefix, sorted by key like S3. A prefix always ends at a folder boundary here. */
  async list(prefix: string, max: number) {
    const folder = prefix.replace(/\/$/, "");
    const base = this.path(folder);
    try {
      const names = await readdir(base, { recursive: true, withFileTypes: true });
      return names
        .filter((d) => d.isFile())
        .map((d) => `${folder}/${join(d.parentPath, d.name).slice(base.length + 1)}`)
        .sort()
        .slice(0, max);
    } catch (e) {
      if (missing(e)) return [];
      throw e;
    }
  }
  async del(keys: string[]) {
    for (const k of keys) await rm(this.path(k), { force: true });
  }

  // ---- uploads: what an S3 presigned PUT does (I12) ----
  private mac(key: string, size: number, exp: number) {
    return createHmac("sha256", this.secret).update(`kara/upload/v1|${key}|${size}|${exp}`).digest();
  }
  sign(key: string, size: number, now = Date.now()) {
    const exp = now + 60_000;
    this.path(key);
    return `/blob/${key}?size=${size}&exp=${exp}&sig=${this.mac(key, size, exp).toString("base64url")}`;
  }
  /** Takes one signed upload; returns the HTTP status S3 would. Exact size, 60 s, never overwrites. */
  async upload(url: URL, headers: Record<string, string | string[] | undefined>, body: Readable, now = Date.now()): Promise<number> {
    const key = url.pathname.slice("/blob/".length);
    const size = Number(url.searchParams.get("size"));
    const exp = Number(url.searchParams.get("exp"));
    const sig = Buffer.from(url.searchParams.get("sig") ?? "", "base64url");
    if (key.length > 512 || !KEY.test(key) || !Number.isSafeInteger(size) || !Number.isSafeInteger(exp)) return 403;
    const want = this.mac(key, size, exp);
    if (sig.length !== want.length || !timingSafeEqual(sig, want) || now > exp) return 403;
    if (Number(headers["content-length"]) !== size || headers["if-none-match"] !== "*") return 403;
    const tmp = await this.temp();
    let n = 0;
    const count = new Transform({
      transform(c: Buffer, _, done) {
        n += c.length;
        done(n > size ? new Error("too_large") : null, c);
      },
    });
    try {
      await pipeline(body, count, createWriteStream(tmp, { mode: 0o600, flags: "wx" }));
      if (n !== size) return 403;
      const p = this.path(key);
      await this.place(tmp, p, link); // fails if the object exists: no overwrite
      return 200;
    } catch (e) {
      return (e as NodeJS.ErrnoException).code === "EEXIST" ? 412 : 400;
    } finally {
      await unlink(tmp).catch(() => {});
    }
  }

  /** The S3 lifecycle rules: files past their prefix's age go, and so do abandoned uploads after a day. Empty folders go
   *  too: their names say who was active in which chat on which day (I4). */
  async sweep(now = Date.now()) {
    for (const [top, keep] of [...Object.entries(KEEP), ["tmp", DAY] as const]) {
      const base = join(this.dir, top);
      const all = await readdir(base, { recursive: true, withFileTypes: true }).catch((e: unknown) => {
        if (missing(e)) return [];
        throw e;
      });
      for (const d of all) {
        if (!d.isFile()) continue;
        const p = join(d.parentPath, d.name);
        const s = await stat(p).catch(() => undefined);
        if (s && now - s.mtimeMs >= keep) await rm(p, { force: true });
      }
      // Deepest first; rmdir refuses a folder that still holds something.
      const folders = all.filter((d) => d.isDirectory()).map((d) => join(d.parentPath, d.name));
      for (const f of folders.sort((x, y) => y.length - x.length)) await rmdir(f).catch(() => {});
    }
  }
}
