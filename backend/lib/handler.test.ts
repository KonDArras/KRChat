import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { handler as hello } from "../handlers/hello.ts";
import { wrap } from "./handler.ts";
import * as crypto from "node:crypto";
vi.mock("node:crypto", async (orig) => {
  const m = await orig<typeof import("node:crypto")>();
  return { ...m, timingSafeEqual: vi.fn(m.timingSafeEqual) };
});
import type { Route } from "./registry.ts";
import { deps } from "./deps.ts";
import { MemoryStore } from "./store.ts";

deps.store = async () => new MemoryStore(); // rate-limit counters (fresh store per call: never limited here)

vi.mock("./originSecret.ts", () => ({ getParam: async () => "s3cret" }));
const S = () => Promise.resolve("s3cret");
const ev = (body?: string, b64 = false, secret: string | null = "s3cret") =>
  ({ body, isBase64Encoded: b64, headers: secret === null ? {} : { "x-origin-secret": secret } }) as unknown as APIGatewayProxyEventV2;
const res = async (p: Promise<unknown>) => (await p) as { statusCode: number; body: string };

afterEach(() => vi.restoreAllMocks());

describe("wrap", () => {
  it("hello happy path", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const r = await res(hello(ev()));
    expect(r.statusCode).toBe(200);
    expect(JSON.parse(r.body)).toEqual({ ok: true, build: "dev" });
  });

  it("200 and error responses carry no-store and nosniff", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    for (const p of [hello(ev()), hello(ev("x"))]) {
      const h = ((await p) as { headers: Record<string, string> }).headers;
      expect(h).toEqual({
        "content-type": "application/json",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
    }
  });

  it("413 for a 1-byte body on hello, before JSON.parse", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const parse = vi.spyOn(JSON, "parse");
    const r = await res(hello(ev("x")));
    expect(r.statusCode).toBe(413);
    expect(r.body).toBe('{"code":"too_large"}');
    expect(parse).not.toHaveBeenCalled();
  });

  it("413 for over-cap base64 (counts decoded bytes)", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const routes: Record<string, Route> = { r: { auth: "public", schema: z.object({}).strict(), maxBody: 6 } };
    const f = wrap("r", async () => ({ status: 200, body: {} }), routes, S);
    const b64 = (s: string) => Buffer.from(s).toString("base64");
    expect((await res(f(ev(b64("1234567"), true)))).statusCode).toBe(413); // 7 > 6
    expect((await res(f(ev(b64("{}"), true)))).statusCode).toBe(200); // 2 decoded bytes
  });

  it("400 with only a code on bad JSON or bad shape", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const routes: Record<string, Route> = { r: { auth: "public", schema: z.object({ a: z.string().max(3) }).strict() } };
    const f = wrap("r", async () => ({ status: 200, body: {} }), routes, S);
    for (const b of ["{nope", '{"a":"x","extra":1}', '{"a":"toolong"}']) {
      const r = await res(f(ev(b)));
      expect(r.statusCode).toBe(400);
      expect(r.body).toBe('{"code":"bad_input"}');
    }
  });

  it("401 on a session route without a token", async () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const routes: Record<string, Route> = { r: { auth: "session", schema: null, maxBody: 0 } };
    const r = await res(wrap("r", async () => ({ status: 200, body: {} }), routes, S)(ev()));
    expect(r.statusCode).toBe(401);
    expect(r.body).toBe('{"code":"unauthorized"}');
  });

  it("500 {code:internal} leaks nothing to response or log", async () => {
    const w = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const f = wrap("hello", async () => {
      throw new Error("PLANTED-SECRET");
    }, undefined, S);
    const r = await res(f(ev()));
    expect(r.statusCode).toBe(500);
    expect(r.body).toBe('{"code":"internal"}');
    expect(r.body + w.mock.calls.map((c) => String(c[0])).join("")).not.toContain("PLANTED-SECRET");
    expect(JSON.parse(String(w.mock.calls[0]![0]))).toMatchObject({ route: "hello", status: 500, code: "internal" });
  });

  describe("origin secret", () => {
    const routes: Record<string, Route> = { r: { auth: "public", schema: z.object({}).strict(), maxBody: 2 } };
    it("403 before body size, JSON.parse and fn, for missing / wrong / other-length header", async () => {
      vi.spyOn(process.stdout, "write").mockImplementation(() => true);
      const parse = vi.spyOn(JSON, "parse");
      const fn = vi.fn(async () => ({ status: 200, body: {} }));
      const f = wrap("r", fn, routes, S);
      for (const sec of [null, "wrong!", "s3cre", "s3cret-and-more"]) {
        for (const b of ["x".repeat(100), "{nope"]) {
          const r = await res(f(ev(b, false, sec)));
          expect(r.statusCode).toBe(403);
          expect(r.body).toBe('{"code":"forbidden"}');
        }
      }
      expect(fn).not.toHaveBeenCalled();
      expect(parse).not.toHaveBeenCalled();
    });
    it("correct header passes", async () => {
      vi.spyOn(process.stdout, "write").mockImplementation(() => true);
      expect((await res(wrap("r", async () => ({ status: 200, body: {} }), routes, S)(ev("{}")))).statusCode).toBe(200);
    });
    it("uses timingSafeEqual", async () => {
      vi.spyOn(process.stdout, "write").mockImplementation(() => true);
      const spy = vi.mocked(crypto.timingSafeEqual);
      spy.mockClear();
      await wrap("r", async () => ({ status: 200, body: {} }), routes, S)(ev("{}"));
      expect(spy).toHaveBeenCalled();
    });
    it("secret fetch failure -> 500 internal, log has code secret_unavailable and no secret", async () => {
      const w = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
      const fn = vi.fn(async () => ({ status: 200, body: {} }));
      const r = await res(wrap("r", fn, routes, async () => { throw new Error("PLANTED-SSM-SECRET"); })(ev("{}")));
      expect(r.statusCode).toBe(500);
      expect(r.body).toBe('{"code":"internal"}');
      expect(fn).not.toHaveBeenCalled();
      const out = w.mock.calls.map((c) => String(c[0])).join("");
      expect(JSON.parse(out)).toMatchObject({ status: 500, code: "secret_unavailable" });
      expect(out + r.body).not.toContain("PLANTED");
    });
  });
});
