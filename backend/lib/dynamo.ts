// Store on the DynamoDB table. Values only through ExpressionAttributeValues; names are fixed or the caller's
// own field names, always through ExpressionAttributeNames. The SDK comes from the Lambda runtime (external in bundles).
import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  DeleteItemCommand,
  GetItemCommand,
  PutItemCommand,
  QueryCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
  UpdateItemCommand,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import { marshall, unmarshall } from "@aws-sdk/util-dynamodb";
import { nowSec, type Counter, type Item, type Key, type Store, type TxOp } from "./store.ts";

const LIVE = "(attribute_not_exists(expiresAt) OR expiresAt > :now)";
const EXISTS_LIVE = `attribute_exists(pk) AND ${LIVE}`;
const ABSENT_OR_EXPIRED = "(attribute_not_exists(pk) OR expiresAt <= :now)";
const m = (v: Record<string, unknown>) => marshall(v, { removeUndefinedValues: true });
/** Only the two key fields: DynamoDB refuses a key with anything more, and a whole row also passes as a `Key`. */
const key = (k: Key) => m({ pk: k.pk, sk: k.sk });

function setExpr(values: Record<string, unknown>) {
  const names: Record<string, string> = {};
  const vals: Record<string, unknown> = {};
  const parts = Object.keys(values).map((f, i) => {
    names[`#f${i}`] = f;
    vals[`:v${i}`] = values[f];
    return `#f${i} = :v${i}`;
  });
  return { UpdateExpression: `SET ${parts.join(", ")}`, names, vals };
}

const failed = (e: unknown) => e instanceof ConditionalCheckFailedException || e instanceof TransactionCanceledException;

export class DynamoStore implements Store {
  private db = new DynamoDBClient({});
  constructor(private table = process.env.TABLE_NAME!) {}

  async get(k: Key) {
    const r = await this.db.send(new GetItemCommand({ TableName: this.table, Key: key(k), ConsistentRead: true }));
    const i = r.Item && (unmarshall(r.Item) as Item);
    return i && (i.expiresAt === undefined || i.expiresAt > nowSec()) ? i : undefined;
  }

  async put(item: Item, create = false) {
    return this.tx([{ put: item, create }]);
  }

  async del(k: Key, when: Record<string, unknown> = {}) {
    const w = Object.entries(when);
    if (w.some(([, v]) => v === undefined)) throw new Error("when: undefined");
    const cond = w.map(([, v], i) => (v === null ? ` AND attribute_not_exists(#w${i})` : ` AND #w${i} = :w${i}`)).join("");
    try {
      const r = await this.db.send(
        new DeleteItemCommand({
          TableName: this.table,
          Key: key(k),
          ConditionExpression: EXISTS_LIVE + cond,
          ...(w.length ? { ExpressionAttributeNames: Object.fromEntries(w.map(([f], i) => [`#w${i}`, f])) } : {}),
          ExpressionAttributeValues: m({ ":now": nowSec(), ...Object.fromEntries(w.flatMap(([, v], i) => (v === null ? [] : [[`:w${i}`, v]]))) }),
          ReturnValues: "ALL_OLD",
        }),
      );
      return r.Attributes && (unmarshall(r.Attributes) as Item);
    } catch (e) {
      if (failed(e)) return undefined;
      throw e;
    }
  }

  async query(pk: string, prefix: string, limit = Infinity) {
    const out: Item[] = [];
    let start: Record<string, unknown> | undefined;
    do {
      const r = await this.db.send(
        new QueryCommand({
          TableName: this.table,
          KeyConditionExpression: "pk = :pk AND begins_with(sk, :p)",
          FilterExpression: LIVE,
          ExpressionAttributeValues: m({ ":pk": pk, ":p": prefix, ":now": nowSec() }),
          ConsistentRead: true,
          ExclusiveStartKey: start && m(start),
        }),
      );
      out.push(...(r.Items ?? []).map((i) => unmarshall(i) as Item));
      start = r.LastEvaluatedKey && unmarshall(r.LastEvaluatedKey);
    } while (start && out.length < limit);
    return out.slice(0, limit);
  }

  async set(k: Key, values: Record<string, unknown>) {
    return this.tx([{ set: k, values }]);
  }

  async incr(counters: Counter[]) {
    const now = nowSec();
    return this.write(
      counters.map((c) => ({
        Update: {
          TableName: this.table,
          Key: m({ pk: c.pk, sk: c.sk }),
          UpdateExpression: "SET n = if_not_exists(n, :zero) + :by, expiresAt = if_not_exists(expiresAt, :exp)",
          ConditionExpression: "attribute_not_exists(n) OR n <= :max",
          ExpressionAttributeValues: m({ ":zero": 0, ":by": c.by ?? 1, ":exp": now + c.ttl, ":max": c.limit - (c.by ?? 1) }),
        },
      })),
    );
  }

  async tx(ops: TxOp[]) {
    const now = nowSec();
    return this.write(
      ops.map((o): TransactWriteItem => {
        if ("put" in o)
          return {
            Put: {
              TableName: this.table,
              Item: m(o.put),
              ...(o.create ? { ConditionExpression: ABSENT_OR_EXPIRED, ExpressionAttributeValues: m({ ":now": now }) } : {}),
            },
          };
        if ("del" in o)
          return {
            Delete: {
              TableName: this.table,
              Key: key(o.del),
              ...(o.mustExist ? { ConditionExpression: EXISTS_LIVE, ExpressionAttributeValues: m({ ":now": now }) } : {}),
            },
          };
        const s = setExpr(o.values);
        const w = Object.entries(o.when ?? {});
        if (w.some(([, v]) => v === undefined)) throw new Error("when: undefined");
        const cond = w.map(([, v], i) => (v === null ? ` AND attribute_not_exists(#w${i})` : ` AND #w${i} = :w${i}`)).join("");
        return {
          Update: {
            TableName: this.table,
            Key: key(o.set),
            UpdateExpression: s.UpdateExpression,
            ConditionExpression: EXISTS_LIVE + cond,
            ExpressionAttributeNames: { ...s.names, ...Object.fromEntries(w.map(([k], i) => [`#w${i}`, k])) },
            ExpressionAttributeValues: m({ ...s.vals, ":now": now, ...Object.fromEntries(w.flatMap(([, v], i) => (v === null ? [] : [[`:w${i}`, v]]))) }),
          },
        };
      }),
    );
  }

  // One op goes as a plain call (half the WCU of a transaction); more go as one transaction.
  // Cancelled only because another write touched the same rows at that moment: tried again, since no condition failed.
  private async write(items: TransactWriteItem[], tries = 3): Promise<boolean> {
    try {
      if (items.length === 1) {
        const i = items[0]!;
        if (i.Put) await this.db.send(new PutItemCommand(i.Put));
        else if (i.Delete) await this.db.send(new DeleteItemCommand(i.Delete));
        else await this.db.send(new UpdateItemCommand(i.Update!));
      } else await this.db.send(new TransactWriteItemsCommand({ TransactItems: items }));
      return true;
    } catch (e) {
      const why = e instanceof TransactionCanceledException ? (e.CancellationReasons ?? []).map((r) => r.Code).filter((x) => x && x !== "None") : [];
      if (tries > 1 && why.length && why.every((x) => x === "TransactionConflict")) {
        await new Promise((r) => setTimeout(r, 20 + Math.random() * 60));
        return this.write(items, tries - 1);
      }
      if (failed(e)) return false;
      throw e;
    }
  }
}
