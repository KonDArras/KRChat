import { expect, it } from "vitest";
import { nameIndex, nameMatches } from "./searchKey.ts";

it.each([
  ["zoe", "Zoë Müller-Smith"],
  ["MULLER", "Zoë Müller-Smith"],
  ["smith z", "Zoë Müller-Smith"],
  ["o'b", "Ann O'Brien"],
])("%s finds %s", (query, name) => expect(nameMatches(query, nameIndex(name))).toBe(true));

it.each([
  ["uller", "Zoë Müller-Smith"],
  ["zoe jones", "Zoë Müller-Smith"],
  ["", "Zoë Müller-Smith"],
  ["  ", "Zoë Müller-Smith"],
])("%s does not find %s", (query, name) => expect(nameMatches(query, nameIndex(name))).toBe(false));
