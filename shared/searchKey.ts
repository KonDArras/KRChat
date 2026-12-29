// Name search, on the device only: the query never leaves it.

/** Lower case, no accents, words split by one space: anything that isn't a letter or digit splits words. */
export function searchKey(text: string): string {
  return text
    .toLowerCase()
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
}

/** Build once per name, not per keystroke. */
export const nameIndex = (name: string): string[] => searchKey(name).split(" ");

/** Every typed word must be the start of some word of the name: first name, surname or both, in any order. */
export function nameMatches(query: string, index: string[]): boolean {
  const typed = searchKey(query).split(" ").filter(Boolean);
  return typed.length > 0 && typed.every((t) => index.some((w) => w.startsWith(t)));
}
