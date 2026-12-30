// The DynamoDB condition built for `when` (store.ts semantics, I37 dver check): null means the attribute is absent.
import { describe, expect, it } from "vitest";
import { TransactionCanceledException } from "@aws-sdk/client-dynamodb";
import { DynamoStore } from "./dynamo.ts";

describe("DynamoStore transactions", () => {
  const ops = [{ put: { pk: "a", sk: "1" } }, { put: { pk: "a", sk: "2" } }];
  const cancelled = (...codes: string[]) => new TransactionCanceledException({ message: "x", $metadata: {}, CancellationReasons: codes.map((Code) => ({ Code })) });
  const run = async (...answers: (Error | null)[]) => {
    const s = new DynamoStore("t");
    let calls = 0;
    (s as unknown as { db: { send: () => Promise<object> } }).db = { send: async () => { const a = answers[calls++]; if (a) throw a; return {}; } };
    return [await s.tx(ops), calls];
  };
  it("a clash with another write is tried again; a failed condition is an answer", async () => {
    expect(await run(cancelled("TransactionConflict", "None"), null)).toEqual([true, 2]);
    expect(await run(cancelled("ConditionalCheckFailed", "None"), null)).toEqual([false, 1]);
    expect(await run(cancelled("ConditionalCheckFailed", "TransactionConflict"), null)).toEqual([false, 1]);
    expect(await run(...Array.from({ length: 5 }, () => cancelled("TransactionConflict")))).toEqual([false, 3]);
  });
});

describe("DynamoStore.tx when", () => {
  it("null becomes attribute_not_exists with no value; a value becomes an equality; undefined is refused", async () => {
    const s = new DynamoStore("t");
    const sent: { input: { ConditionExpression?: string; ExpressionAttributeValues?: Record<string, unknown> } }[] = [];
    (s as unknown as { db: { send: (c: (typeof sent)[number]) => Promise<object> } }).db = { send: async (c) => (sent.push(c), {}) };
    await s.tx([{ set: { pk: "p", sk: "s" }, values: { dver: 1 }, when: { dver: null, gen: 3 } }]);
    const i = sent[0]!.input;
    expect(i.ConditionExpression).toContain("attribute_not_exists(#w0)");
    expect(i.ConditionExpression).toContain("#w1 = :w1");
    expect(Object.keys(i.ExpressionAttributeValues!)).not.toContain(":w0");
    await expect(s.tx([{ set: { pk: "p", sk: "s" }, values: {}, when: { x: undefined } }])).rejects.toThrow();
  });
});

describe("DynamoStore keys", () => {
  it("a whole row given as a key is cut to pk and sk: DynamoDB refuses anything more", async () => {
    const s = new DynamoStore("t");
    const sent: { input: { Key?: object; TransactItems?: Record<string, { Key?: object }>[] } }[] = [];
    (s as unknown as { db: { send: (c: (typeof sent)[number]) => Promise<object> } }).db = { send: async (c) => (sent.push(c), {}) };
    const row = { pk: "DIR", sk: "A#x", acc: "x", handle: "h" };
    await s.get(row);
    await s.del(row);
    await s.set(row, { n: 1 });
    await s.tx([{ del: row }, { set: row, values: { n: 1 } }]);
    const keys = sent.flatMap(({ input: i }) => i.TransactItems?.map((t) => Object.values(t)[0]!.Key) ?? [i.Key]);
    expect(keys).toEqual(Array(5).fill({ pk: { S: "DIR" }, sk: { S: "A#x" } }));
  });
});
