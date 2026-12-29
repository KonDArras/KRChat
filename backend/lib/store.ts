// The single-table store as the few operations the account Lambdas need. Two implementations: DynamoDB
// (dynamo.ts) and this in-memory one (unit tests and the e2e fake backend), with the same semantics:
// - every read filters on `expiresAt > now` (I4: TTL deletion lags up to 48 h);
// - "create" succeeds when the key is absent or expired; `del` returns the live old item (single-use consume);
// - `incr` bumps capped counters all-or-nothing; `tx` applies all ops or none.

export type Item = { pk: string; sk: string; expiresAt?: number } & Record<string, unknown>;
export type Key = { pk: string; sk: string };
/** `by` (default 1) is how much one call adds, for byte-weighted budgets. */
export type Counter = Key & { limit: number; ttl: number; by?: number };
export type TxOp =
  | { put: Item; create?: boolean }
  | { del: Key; mustExist?: boolean }
  /** `when`: each field must equal its value; `null` means the field is absent. */
  | { set: Key; values: Record<string, unknown>; when?: Record<string, unknown> };

export interface Store {
  get(k: Key): Promise<Item | undefined>;
  put(item: Item, create?: boolean): Promise<boolean>;
  /** `when` as in `tx` set: a row that does not match is left in place and `undefined` returned. */
  del(k: Key, when?: Record<string, unknown>): Promise<Item | undefined>;
  /** Live items under pk whose sk starts with prefix, in sk order; at most `limit` if given. */
  query(pk: string, prefix: string, limit?: number): Promise<Item[]>;
  /** Sets fields on a live item; false if there is none. */
  set(k: Key, values: Record<string, unknown>): Promise<boolean>;
  /** Adds `by` (1) to each counter (n) if every one stays <= its limit; otherwise changes nothing. ttl in seconds. */
  incr(counters: Counter[]): Promise<boolean>;
  tx(ops: TxOp[]): Promise<boolean>;
}

/** `null`: the field must be absent (Dynamo `attribute_not_exists`); `undefined` is a caller bug. */
function whenFails(row: Item, k: string, v: unknown) {
  if (v === undefined) throw new Error("when: undefined");
  return v === null ? k in row : row[k] !== v;
}
export const nowSec = () => Math.floor(Date.now() / 1000);
const live = (i: Item | undefined, now: number) => (i && (i.expiresAt === undefined || i.expiresAt > now) ? i : undefined);

export class MemoryStore implements Store {
  readonly rows = new Map<string, Item>();
  /** Every item written, in order (I24 test: scan for raw emails and invite tokens). */
  readonly writes: Item[] = [];
  private k = (k: Key) => `${k.pk}\u0000${k.sk}`;
  private live = (k: Key) => live(this.rows.get(this.k(k)), nowSec());
  private write(i: Item) {
    const c = structuredClone(i);
    this.rows.set(this.k(c), c);
    this.writes.push(c);
  }

  async get(k: Key) {
    const i = this.live(k);
    return i && structuredClone(i);
  }
  async put(item: Item, create = false) {
    return this.tx([{ put: item, create }]);
  }
  async del(k: Key, when?: Record<string, unknown>) {
    const i = this.live(k);
    if (i && Object.entries(when ?? {}).some(([f, v]) => whenFails(i, f, v))) return undefined;
    this.rows.delete(this.k(k));
    return i;
  }
  async query(pk: string, prefix: string, limit = Infinity) {
    const now = nowSec();
    return [...this.rows.values()]
      .filter((i) => i.pk === pk && i.sk.startsWith(prefix) && live(i, now))
      .sort((a, b) => (a.sk < b.sk ? -1 : 1))
      .slice(0, limit)
      .map((i) => structuredClone(i));
  }
  async set(k: Key, values: Record<string, unknown>) {
    return this.tx([{ set: k, values }]);
  }
  async incr(counters: Counter[]) {
    const now = nowSec();
    for (const c of counters) if (Number(this.live(c)?.n ?? 0) + (c.by ?? 1) > c.limit) return false;
    for (const c of counters) {
      const cur = this.live(c);
      this.write({ pk: c.pk, sk: c.sk, n: Number(cur?.n ?? 0) + (c.by ?? 1), expiresAt: cur?.expiresAt ?? now + c.ttl });
    }
    return true;
  }
  async tx(ops: TxOp[]) {
    for (const o of ops) {
      if ("put" in o && o.create && this.live(o.put)) return false;
      if ("del" in o && o.mustExist && !this.live(o.del)) return false;
      if ("set" in o && (!this.live(o.set) || Object.entries(o.when ?? {}).some(([k, v]) => whenFails(this.live(o.set)!, k, v)))) return false;
    }
    for (const o of ops) {
      if ("put" in o) this.write(o.put);
      else if ("del" in o) this.rows.delete(this.k(o.del));
      else this.write({ ...this.live(o.set)!, ...o.values });
    }
    return true;
  }
}
