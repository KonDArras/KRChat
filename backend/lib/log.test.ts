import { afterEach, expect, it, vi } from "vitest";
import { log } from "./log.ts";

afterEach(() => vi.restoreAllMocks());

it("writes only route,status,code,ms", () => {
  const w = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  log({ route: "r", status: 400, code: "bad_input", ms: 3, url: "https://x", body: "secret" } as never);
  const line = JSON.parse(String(w.mock.calls[0]![0]));
  expect(Object.keys(line).sort()).toEqual(["code", "ms", "route", "status"]);
  expect(JSON.stringify(line)).not.toMatch(/secret|https/);
});

it("drops a code that is not short snake_case, keeps too_large", () => {
  const w = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  for (const code of ["user@example.com", "https://x.test/a", "Bad_Code", "a".repeat(33), ""]) {
    log({ route: "r", status: 400, code, ms: 1 });
  }
  log({ route: "r", status: 413, code: "too_large", ms: 1 });
  const lines = w.mock.calls.map((c) => JSON.parse(String(c[0])));
  for (const l of lines.slice(0, -1)) expect(l).not.toHaveProperty("code");
  expect(lines.at(-1).code).toBe("too_large");
  expect(w.mock.calls.map((c) => String(c[0])).join("")).not.toMatch(/example|https/);
});

it("omits code when absent", () => {
  const w = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  log({ route: "r", status: 200, ms: 1 });
  expect(Object.keys(JSON.parse(String(w.mock.calls[0]![0]))).sort()).toEqual(["ms", "route", "status"]);
});
