import { expect, test } from '@playwright/test';
import { addAuthenticator, signup, testInvite } from './helpers.ts';

test('I14: CSP header on document, worker and sw.js; no violations; inline script blocked', async ({ page, request }) => {
  const violations: string[] = [];
  const consoleErrors: string[] = [];
  const origins = new Set<string>();
  const workerUrls: string[] = [];
  page.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
  page.on('pageerror', (e) => consoleErrors.push(e.message));
  page.on('request', (r) => {
    const u = new URL(r.url());
    origins.add(u.origin);
    if (/worker/i.test(u.pathname)) workerUrls.push(r.url());
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window as unknown as { __v: string[] }).__v.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
    (window as unknown as { __v: string[] }).__v = [];
  });
  const main = await page.goto('/');
  await expect(page.getByTestId('kcore-status')).toHaveAttribute('data-state', 'no_account');
  await expect(page.getByTestId('sw-status')).toHaveAttribute('data-state', 'active');
  violations.push(...(await page.evaluate(() => (window as unknown as { __v: string[] }).__v)));

  const need = ["require-trusted-types-for 'script'", 'trusted-types kc-sw kc-worker', "script-src 'self' 'wasm-unsafe-eval'"];
  const hdr = main!.headers()['content-security-policy'];
  for (const n of need) expect(hdr).toContain(n);
  expect(workerUrls.length).toBeGreaterThan(0);
  for (const u of [...workerUrls, new URL('/sw.js', page.url()).href]) {
    const r = await request.get(u);
    expect(r.headers()['content-security-policy'], u).toContain("require-trusted-types-for 'script'");
  }

  expect(violations).toEqual([]);
  expect(consoleErrors).toEqual([]);
  expect([...origins]).toEqual([new URL(page.url()).origin]); // I1: nothing leaves the origin

  const blocked = await page.evaluate(() => {
    let threw = false;
    try {
      const s = document.createElement('script');
      s.textContent = 'window.__pwned = 1';
      document.head.appendChild(s);
    } catch {
      threw = true;
    }
    // eval is not asserted here: Playwright's own evaluate context is exempt from the page's eval check (csp.test.ts covers the header).
    return { threw, pwned: (window as unknown as { __pwned?: number }).__pwned };
  });
  expect(blocked).toEqual({ threw: true, pwned: undefined });
});

test('I18/D2: SW precache holds only the shell; offline navigation shows the offline page', async ({ page, context }) => {
  await page.goto('/');
  await expect(page.getByTestId('sw-status')).toHaveAttribute('data-state', 'active');
  await page.reload(); // now controlled by the SW
  const cached = await page.evaluate(async () => {
    const out: string[] = [];
    for (const k of await caches.keys()) for (const r of await (await caches.open(k)).keys()) out.push(new URL(r.url).pathname);
    return out.sort();
  });
  expect(cached).toEqual(['/icon-192.png', '/icon-512.png', '/icon-maskable-512.png', '/manifest.webmanifest', '/offline.css', '/offline.html']);

  await context.setOffline(true);
  await page.goto('/').catch(() => {});
  await expect(page.locator('h1').first()).toHaveText('You are offline');
  await context.setOffline(false);
});

test('D2: manifest is KaraChat and icons resolve', async ({ request }) => {
  const m = await (await request.get('/manifest.webmanifest')).json();
  expect(m.name).toBe('KaraChat');
  for (const i of m.icons) expect((await request.get('/' + i.src)).ok()).toBe(true);
});

test('I14: zero CSP / Trusted Types violations and no other origins across the whole signup flow', async ({ page, request }) => {
  const consoleErrors: string[] = [];
  const origins = new Set<string>();
  page.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
  page.on('pageerror', (e) => consoleErrors.push(e.message));
  page.on('request', (r) => origins.add(new URL(r.url()).origin));
  await page.addInitScript(() => {
    (window as unknown as { __v: string[] }).__v = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      (window as unknown as { __v: string[] }).__v.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  await addAuthenticator(page);
  await signup(page, request, await testInvite(request));
  await page.getByTestId('go-settings').click();
  await expect(page.getByTestId('device')).toHaveCount(1);
  expect(await page.evaluate(() => (window as unknown as { __v: string[] }).__v)).toEqual([]);
  expect(consoleErrors).toEqual([]);
  expect([...origins]).toEqual([new URL(page.url()).origin]);
  // the session token is in memory only
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + document.cookie);
  expect(stored).toBe('{}{}');
});
