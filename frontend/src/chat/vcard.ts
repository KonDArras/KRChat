/** EMAIL lines of a vCard file (folded lines joined first); nothing else is read. */
export const vcardEmails = (text: string) =>
  [...text.replace(/\r?\n[ \t]/g, '').matchAll(/^(?:[\w-]+\.)?EMAIL[^:\r\n]*:([^\r\n]+)$/gim)].map((m) => m[1]!.trim());
