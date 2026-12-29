import { describe, expect, it } from 'vitest';
import { csp } from '../../csp.ts';
import { embedOf } from './embed.ts';

describe('video players', () => {
  it('builds a player only from a checked id on a fixed host', () => {
    const yt = 'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=1&playsinline=1&rel=0';
    for (const u of ['https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=5', 'https://youtu.be/dQw4w9WgXcQ?si=abc', 'https://m.youtube.com/shorts/dQw4w9WgXcQ', 'https://youtube.com/live/dQw4w9WgXcQ']) expect(embedOf(u)?.src, u).toBe(yt);
    expect(embedOf('https://www.instagram.com/reel/C1a2b3D4e5F/?igsh=x')?.src).toBe('https://www.instagram.com/reel/C1a2b3D4e5F/embed/');
    expect(embedOf('https://instagram.com/some.one/p/C1a2b3D4e5F/')?.src).toBe('https://www.instagram.com/p/C1a2b3D4e5F/embed/');
    expect(embedOf('https://www.tiktok.com/@some.one/video/7234567890123456789?_r=1')?.src).toBe('https://www.tiktok.com/player/v1/7234567890123456789?autoplay=1&rel=0');
  });
  it('refuses everything else', () => {
    for (const u of ['', 'javascript:alert(1)', 'https://youtube.com.evil.example/watch?v=dQw4w9WgXcQ', 'https://evil.example/youtu.be/dQw4w9WgXcQ', 'https://youtu.be/dQw4w9WgXcQ"onload=', 'https://www.youtube.com/watch?v=../../x', 'https://www.youtube.com/@channel', 'https://www.instagram.com/some.one/', 'https://vm.tiktok.com/ZM123/', 'https://www.tiktok.com/@a/photo/7234567890123456789'])
      expect(embedOf(u), u).toBeNull();
  });
  it('the CSP lets in exactly the three player hosts', () => {
    const allowed = /frame-src ([^;]+)/.exec(csp({ dev: false }))![1]!.split(' ');
    const used = ['https://youtu.be/dQw4w9WgXcQ', 'https://instagram.com/p/C1a2b3D4e5F', 'https://tiktok.com/@a/video/7234567890123456789'].map((u) => new URL(embedOf(u)!.src).origin);
    expect(allowed).toEqual(used);
  });
});
