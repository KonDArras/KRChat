// The Store (backend/lib/store.ts) on SQLite, for a home server. Same semantics as DynamoStore and MemoryStore:
// every read treats an expired row as absent (I4), `create` succeeds on an absent or expired key, tx and incr are all or
// nothing. node:sqlite is synchronous, so a BEGIN IMMEDIATE block can't interleave with another request.
import { DatabaseSync } from "node:sqlite";
import { nowSec, type Counter, type Item, type Key, type Store, type TxOp } from "../../backend/lib/store.ts";

type Row = { body: string };
/** `null`: the field must be absent; `undefined` is a caller bug (as in store.ts). */
const whenFails = (row: Item, when: Record<string, unknown> = {}) =>
  Object.entries(when).some(([k, v]) => {
    if (v === undefined) throw new Error("when: undefined");
    return v === null ? k in row : row[k] !== v;
  });

export class SqliteStore implements Store {
  private db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    // secure_delete: deleted and expired rows are overwritten, not left in free pages (30-day retention, I4).
    this.db.exec(`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS items (pk TEXT NOT NULL, sk TEXT NOT NULL, exp INTEGER, body TEXT NOT NULL, PRIMARY KEY (pk, sk)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS items_exp ON items (exp) WHERE exp IS NOT NULL;`);
  }

  private live(k: Key): Item | undefined {
    const r = this.db.prepare("SELECT body FROM items WHERE pk = ? AND sk = ? AND (exp IS NULL OR exp > ?)").get(k.pk, k.sk, nowSec()) as Row | undefined;
    return r && (JSON.parse(r.body) as Item);
  }
  private write(i: Item) {
    this.db.prepare("INSERT OR REPLACE INTO items (pk, sk, exp, body) VALUES (?, ?, ?, ?)").run(i.pk, i.sk, i.expiresAt ?? null, JSON.stringify(i));
  }
  private remove(k: Key) {
    this.db.prepare("DELETE FROM items WHERE pk = ? AND sk = ?").run(k.pk, k.sk);
  }
  private atomic<T>(f: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const r = f();
      this.db.exec("COMMIT");
      return r;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  async get(k: Key) {
    return this.live(k);
  }
  async put(item: Item, create = false) {
    return this.tx([{ put: item, create }]);
  }
  async del(k: Key, when?: Record<string, unknown>) {
    return this.atomic(() => {
      const i = this.live(k);
      if (i && whenFails(i, when)) return undefined;
      this.remove(k);
      return i;
    });
  }
  async query(pk: string, prefix: string, limit = Infinity) {
    // substr, not LIKE: handles may hold "_", a LIKE wildcard. BINARY order equals DynamoDB's byte order for our ASCII keys.
    const rows = this.db
      .prepare("SELECT body FROM items WHERE pk = ? AND sk >= ? AND substr(sk, 1, ?) = ? AND (exp IS NULL OR exp > ?) ORDER BY sk LIMIT ?")
      .all(pk, prefix, prefix.length, prefix, nowSec(), Number.isFinite(limit) ? limit : -1) as Row[];
    return rows.map((r) => JSON.parse(r.body) as Item);
  }
  async set(k: Key, values: Record<string, unknown>) {
    return this.tx([{ set: k, values }]);
  }
  async incr(counters: Counter[]) {
    return this.atomic(() => {
      const cur = counters.map((c) => this.live(c));
      if (counters.some((c, n) => Number(cur[n]?.n ?? 0) + (c.by ?? 1) > c.limit)) return false;
      counters.forEach((c, n) => this.write({ pk: c.pk, sk: c.sk, n: Number(cur[n]?.n ?? 0) + (c.by ?? 1), expiresAt: cur[n]?.expiresAt ?? nowSec() + c.ttl }));
      return true;
    });
  }
  async tx(ops: TxOp[]) {
    for (const o of ops) if ("set" in o && Object.values(o.when ?? {}).includes(undefined)) throw new Error("when: undefined");
    return this.atomic(() => {
      for (const o of ops) {
        if ("put" in o && o.create && this.live(o.put)) return false;
        if ("del" in o && o.mustExist && !this.live(o.del)) return false;
        if ("set" in o) {
          const row = this.live(o.set);
          if (!row || whenFails(row, o.when)) return false;
        }
      }
      for (const o of ops) {
        if ("put" in o) this.write(o.put);
        else if ("del" in o) this.remove(o.del);
        else this.write({ ...this.live(o.set)!, ...o.values });
      }
      return true;
    });
  }

  /** Every live row, for a backup, and all of them at once into a new store (backup.ts). */
  all(): Item[] {
    return (this.db.prepare("SELECT body FROM items WHERE exp IS NULL OR exp > ?").all(nowSec()) as Row[]).map((r) => JSON.parse(r.body) as Item);
  }
  load(items: Item[]) {
    this.atomic(() => items.forEach((i) => this.write(i)));
  }

  /** What DynamoDB's TTL does: expired rows are deleted for good. */
  sweep() {
    this.db.prepare("DELETE FROM items WHERE exp IS NOT NULL AND exp <= ?").run(nowSec());
    this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  }
  close() {
    this.db.close();
  }
}
