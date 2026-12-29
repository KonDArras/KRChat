// base64url without padding (the one wire format for bytes). Used by the kcore worker and the WebAuthn glue.
export function toB64(u: Uint8Array | ArrayBuffer): string {
  const b = u instanceof Uint8Array ? u : new Uint8Array(u);
  let s = '';
  // In slices: attachments are up to 25 MiB, and one char at a time is slow; apply() takes at most ~64 K arguments.
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad_b64');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
