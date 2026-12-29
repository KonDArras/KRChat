import { readdirSync } from "node:fs";
import { expect, it } from "vitest";
import { findViolations } from "../../shared/index.ts";
import { PUBLIC_ROUTES, ROUTES, type Route } from "./registry.ts";

const dir = new URL("../handlers/", import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts")).map((f) => f.slice(0, -3));

it("every handler route is registered and vice versa", async () => {
  const keys: string[] = [];
  for (const f of files) {
    const m = (await import(`../handlers/${f}.ts`)) as { routes?: Record<string, unknown> };
    if (m.routes) keys.push(...Object.keys(m.routes).map((r) => `${f}/${r}`));
    else keys.push(f);
  }
  expect(keys.sort()).toEqual(Object.keys(ROUTES).sort());
}, 30_000); // cold imports of the handlers (WebAuthn library) are slow on /mnt/c

it("public routes are exactly PUBLIC_ROUTES (hello and the auth Lambda)", () => {
  const pub = Object.entries(ROUTES as Record<string, Route>).filter(([, r]) => r.auth === "public").map(([k]) => k);
  expect(pub.sort()).toEqual([...PUBLIC_ROUTES].sort());
});

it("every route schema is strict and capped", () => {
  for (const [k, r] of Object.entries(ROUTES as Record<string, Route>))
    if (r.schema) expect([k, findViolations(r.schema)]).toEqual([k, []]);
});
