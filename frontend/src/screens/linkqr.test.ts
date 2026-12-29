// I37a: the link QR is plain text, never a URL, and only our 4-word payload is taken from a scan.
import { describe, expect, it } from 'vitest';
import { encodeQR } from 'qr';
import decodeQR from 'qr/decode.js';
import { qrPayload, wordsFromQr } from './LinkQr.tsx';

const WORDS = 'abandon zoo letter quiz';

/** The QR as an RGBA bitmap, 4 px per module, the way a camera frame reaches the decoder. */
function bitmap(text: string) {
  const m = encodeQR(text, 'raw', { ecc: 'medium', border: 2 });
  const s = 4;
  const n = m.length * s;
  const data = new Uint8ClampedArray(n * n * 4).fill(255);
  m.forEach((row, y) =>
    row.forEach((on, x) => {
      if (!on) return;
      for (let dy = 0; dy < s; dy++)
        for (let dx = 0; dx < s; dx++) data.fill(0, ((y * s + dy) * n + x * s + dx) * 4, ((y * s + dy) * n + x * s + dx) * 4 + 3);
    }),
  );
  return { width: n, height: n, data };
}

describe('link QR (I37a)', () => {
  it('is plain text, not a URL, and round-trips through the decoder', () => {
    const p = qrPayload(WORDS);
    expect(p).not.toMatch(/^[a-z][a-z0-9+.-]*:\/\//i);
    expect(p).not.toMatch(/https?:/i);
    expect(wordsFromQr(decodeQR(bitmap(p)))).toBe(WORDS);
  });

  it('ignores anything that is not 4 lowercase words with our prefix', () => {
    for (const bad of [WORDS, 'https://evil.test/kara:a b c d', 'kara:abandon zoo letter', 'kara:abandon zoo letter quiz more', 'kara:ABANDON zoo letter quiz', 'kara:a<b zoo letter quiz'])
      expect(wordsFromQr(bad)).toBeNull();
  });
});
