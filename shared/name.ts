// Display names (I53): one schema for the device and the server. The client normalizes with normName(); the
// server refuses anything not already normalized (no transform). Names are labels: the ASCII @handle always shows next to them.
import { z } from "zod";
import { searchKey } from "./searchKey.ts";

/** Handles and display names that look like the system (compared without case, accents, spaces or signs). */
export const RESERVED_NAMES = ["admin", "karachat", "support", "root", "system"];

export const normName = (s: string) => s.normalize("NFC").trim().replace(/\s+/gu, " ");

const LATIN = /\p{Script=Latin}/u;
/** A reserved name, or one with letters swapped for lookalikes from another alphabet. */
function reserved(s: string) {
  const key = [...searchKey(s).replace(/ /g, "")];
  return key.some((c) => LATIN.test(c)) && RESERVED_NAMES.some((r) => r.length === key.length && key.every((c, i) => c === r[i] || (/\p{L}/u.test(c) && !LATIN.test(c))));
}
// @ and its lookalikes (U+FF20, U+FE6B) are refused so a name cannot carry a fake @handle.
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}@\uFF20\uFE6B]/u;
// Characters that draw nothing (Hangul fillers, blank Braille, joiners, variation selectors): a name could look empty or
// like a reserved one. Only U+FE0F, which emoji carry, is allowed; it is left out before the checks.
const BLANK = /[\p{Default_Ignorable_Code_Point}\u2800]/u;

function valid(s: string) {
  const n = [...s].length;
  const seen = s.replace(/\uFE0F/gu, "");
  return (
    s === normName(s) &&
    n >= 1 &&
    n <= 40 &&
    !BAD_CHARS.test(s) &&
    !BLANK.test(seen) &&
    !/\p{M}{3,}/u.test(s) &&
    /[\p{L}\p{N}]/u.test(s) &&
    !reserved(seen)
  );
}

/** `.max(160)` is the schema-walk cap (I6); `valid` holds the real limit of 40 code points. */
export const DisplayName = z.string().min(1).max(160).refine(valid);
