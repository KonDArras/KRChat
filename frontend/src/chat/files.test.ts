import { describe, expect, it, vi } from 'vitest';

vi.stubGlobal('location', { origin: 'https://chat.example.org' });
const { firstLink, inlineType, unfurlable, autoPreview } = await import('./files.ts');

const gif = (w: number, h: number) => new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, w & 255, w >> 8, h & 255, h >> 8, 0, 0]);
/** A JPEG header: SOI, an APP0 segment, then a SOF0 frame header with the size. */
const jpeg = (w: number, h: number, sof = 0xc0) =>
  new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, sof, 0, 11, 8, h >> 8, h & 255, w >> 8, w & 255, 1, 1, 0x11, 0]);

describe('inlineType (I42): JPEG from the bytes only, ≤ 16 MP', () => {
  it('accepts JPEG headers with a sane size', () => {
    expect(inlineType(jpeg(40, 30))).toBe('image/jpeg');
    expect(inlineType(jpeg(4000, 4000, 0xc2))).toBe('image/jpeg'); // progressive
  });
  it('refuses bombs, zero sizes and everything else', () => {
    expect(inlineType(jpeg(5000, 4000))).toBeNull();
    expect(inlineType(gif(1, 1))).toBeNull(); // GIF frames can outgrow the header: downloaded
    expect(inlineType(jpeg(0, 10))).toBeNull();
    expect(inlineType(new TextEncoder().encode('<html><script>alert(1)</script>'))).toBeNull();
    expect(inlineType(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBeNull(); // PNG
    expect(inlineType(new Uint8Array([0xff, 0xd8, 0xff]))).toBeNull(); // truncated
    expect(inlineType(jpeg(10, 10, 0xc4))).toBeNull(); // DHT is not a frame header
  });
});

describe('link previews', () => {
  it('finds the first http(s) link without trailing punctuation', () => {
    expect(firstLink('see https://example.com/a?b=1). ok')).toBe('https://example.com/a?b=1');
    expect(firstLink('ftp://x.y and http://a.b/c,')).toBe('http://a.b/c');
    expect(firstLink('no links')).toBeNull();
  });
  it('strips the fragment and never sends this app’s own links', () => {
    expect(unfurlable('https://example.com/a#token=secret')).toBe('https://example.com/a');
    expect(unfurlable('https://chat.example.org/invite#abc')).toBeNull();
    expect(unfurlable('javascript:alert(1)')).toBeNull();
    expect(unfurlable(`https://example.com/${'a'.repeat(1000)}`)).toBeNull();
  });
  it('previews query-string links only on a tap', () => {
    expect(autoPreview('https://example.com/a')).toBe(true);
    expect(autoPreview('https://example.com/reset?token=1')).toBe(false);
  });
});
