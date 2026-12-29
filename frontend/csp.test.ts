import { describe, expect, it } from 'vitest';
import { csp } from './csp.ts';

describe('csp', () => {
  const prod = csp({ dev: false });
  it('prod requires Trusted Types with named policies and nothing loose', () => {
    expect(prod).toContain("require-trusted-types-for 'script'");
    expect(prod).toContain('trusted-types kc-sw kc-worker');
    expect(prod).not.toContain("'unsafe-inline'");
    expect(prod).not.toContain("'unsafe-eval'");
    expect(prod).not.toContain("'default'");
    expect(prod).not.toContain('ws:');
    // The only other origins: the app's own WebSocket host, the blobs bucket's exact host for uploads (I44), and the
    // three video players, as frames only.
    expect(prod).toContain('frame-src https://www.youtube-nocookie.com https://www.instagram.com https://www.tiktok.com;');
    expect(prod.replace(/frame-src[^;]+/, '').match(/https?:[^ ;]*/g)).toEqual(['https://karachat-blobs-000000000000.s3.eu-central-1.amazonaws.com']);
    expect(prod).toContain("connect-src 'self' wss://ws.chat.example.org https://karachat-blobs-000000000000.s3.eu-central-1.amazonaws.com;");
    expect(prod).toContain("img-src 'self' blob:;");
    expect(prod).not.toContain('data:');
    expect(prod).not.toMatch(/\*/);
    expect(prod.match(/wss:\/\/[^ ;]+/g)).toEqual(['wss://ws.chat.example.org']);
  });
  it('a home server allows only its own host', () => {
    const home = csp({ dev: false, home: 'chat.example.org' });
    expect(home).toContain("connect-src 'self' wss://chat.example.org;");
    expect(home.replace(/frame-src[^;]+/, '')).not.toMatch(/ws\.|amazonaws|https?:/);
    expect(home.replace(/connect-src[^;]+/, '')).toBe(prod.replace(/connect-src[^;]+/, ''));
  });
  it('dev differs only by the localhost websocket', () => {
    const dev = csp({ dev: true, hmrPort: 5173 });
    expect(dev.replace(' ws://localhost:5173', '')).toBe(prod);
  });
});
