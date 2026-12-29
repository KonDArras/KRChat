import { describe, expect, it, vi } from 'vitest';
import { isInApp, outsideLink } from './inapp.ts';

const A = 'Mozilla/5.0 (Linux; Android 15; Pixel 8';
const I = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)';

describe('browsers inside other apps', () => {
  it('are recognised', () => {
    for (const ua of [
      `${A} Build/AP4A; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/Orca-Android;FBAV/485.0.0;]`,
      `${A} Build/AP4A; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 Instagram 360.0.0 Android`,
      `${A} Build/AP4A; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36`,
      `${I} Mobile/22B83 [FBAN/MessengerForiOS;FBAV/485.0.0]`,
      `${I} Mobile/22B83 Instagram 360.0.0 (iPhone16,1; iOS 18_1)`,
      `${I} Mobile/22B83`,
    ])
      expect(isInApp(ua, false), ua).toBe(true);
  });
  it('real browsers and the installed app are not', () => {
    for (const ua of [
      `${A}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36`,
      `${I} Version/18.1 Mobile/15E148 Safari/604.1`,
      `${I} CriOS/131.0.0.0 Mobile/15E148 Safari/604.1`,
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    ])
      expect(isInApp(ua, false), ua).toBe(false);
    expect(isInApp(`${I} Mobile/22B83`, true)).toBe(false);
  });
  it('the Android link keeps the invite, and other phones get none', () => {
    vi.stubGlobal('navigator', { userAgent: `${A})`, maxTouchPoints: 5 });
    expect(outsideLink('https://chat.example.org/#/invite/abc')).toMatch(/^intent:\/\/chat\.example\.org\/#\/invite\/abc#Intent;scheme=https;/);
    vi.stubGlobal('navigator', { userAgent: I, maxTouchPoints: 5 });
    expect(outsideLink('https://chat.example.org/')).toBeNull();
    vi.unstubAllGlobals();
  });
});
