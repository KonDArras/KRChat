import { describe, expect, it } from "vitest";
import { z } from "zod";
import { allSchemas } from "./index.ts";
import { findViolations } from "./schemaWalk.ts";
import { DisplayName, normName, RESERVED_NAMES } from "./dir.ts";

describe("shared schemas (I6)", () => {
  it("has at least one schema and all are strict and capped", () => {
    expect(Object.keys(allSchemas).length).toBeGreaterThan(0);
    for (const [name, s] of Object.entries(allSchemas)) expect([name, findViolations(s)]).toEqual([name, []]);
  });

  it("flags a non-strict object", () => {
    expect(findViolations(z.object({ a: z.string().max(1) }))).not.toEqual([]);
  });
  it("flags an uncapped string", () => {
    expect(findViolations(z.object({ a: z.string() }).strict())).not.toEqual([]);
  });
  it("flags an uncapped array", () => {
    expect(findViolations(z.object({ a: z.array(z.string().max(1)) }).strict())).not.toEqual([]);
  });
  it("flags a nested violation", () => {
    expect(findViolations(z.object({ a: z.object({ b: z.string().max(1) }) }).strict())).not.toEqual([]);
  });
});

describe("DisplayName (I53)", () => {
  const ok = (s: string) => DisplayName.safeParse(s).success;
  it.each([
    ["RLO U+202E", "ab\u202Ecd"],
    ["ZWJ U+200D", "a\u200Db"],
    ["BOM U+FEFF", "\uFEFFab"],
    ["NFD input", "Cafe\u0301"],
    ["41 code points", "a".repeat(41)],
    ["Cyrillic lookalike of Admin", "\u0410dmin"],
    ["reserved after folding", "Kara Chat"],
    ["fake handle", "Bob @bob"],
    ["fullwidth at sign", "Bob \uFF20bob"],
    ["small at sign", "Bob \uFE6Bbob"],
    ["marks only", "\u0301\u0301"],
    ["3 combining marks in a row", "x\u0305\u0306\u0307"],
    ["leading spaces", "  a"],
    ["double space", "a  b"],
    ["empty", ""],
    ["no letter or digit", "---"],
    ["Hangul filler only", "\u3164"],
    ["reserved plus a Hangul filler", "Admin\u3164"],
    ["reserved plus an emoji selector", "Admin\uFE0F"],
    ["blank Braille", "Ann \u2800"],
    ["combining grapheme joiner", "Ad\u034Fmin"],
  ])("refuses %s", (_, s) => expect(ok(s)).toBe(false));
  it.each(["Zoë", "Ann-Marie O'Neil", "a".repeat(40), "😀 Ann", "Ann ❤️"])("accepts %j", (s) => expect(ok(s)).toBe(true));
  it("normName makes a refused input acceptable", () => {
    expect(ok(normName("  Cafe\u0301   Bar "))).toBe(true);
  });
  it("RESERVED_NAMES has the handle list", () => expect(RESERVED_NAMES).toContain("admin"));
});
