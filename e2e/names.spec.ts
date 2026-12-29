import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, apiPost, randomUser, signup, testInvite } from './helpers.ts';

// Display names and account search over the in-memory directory (I53, I54).
test.describe.configure({ mode: 'serial', timeout: 120_000 });

type P = { page: Page; u: Awaited<ReturnType<typeof signup>> };
const NAME = 'Zoë Müller-Smith';
const EVIL = '<img src=x onerror=alert(1)>';

async function person(browser: Browser, request: Parameters<typeof signup>[1], name: string): Promise<P> {
  const page = await (await browser.newContext()).newPage();
  await page.addInitScript(() => {
    (window as unknown as { __v: string[] }).__v = [];
    document.addEventListener('securitypolicyviolation', (e) => (window as unknown as { __v: string[] }).__v.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  await addAuthenticator(page);
  const u = await signup(page, request, await testInvite(request), { ...randomUser(), name });
  return { page, u };
}
const violations = (p: P) => p.page.evaluate(() => (window as unknown as { __v: string[] }).__v);

let a: P, b: P, c: P;
test.afterAll(async () => {
  for (const p of [a, b, c]) await p?.page.context().close();
});

test('search by name (without accents, partial) and by handle prefix, with no request while typing', async ({ browser, request }) => {
  b = await person(browser, request, NAME);
  c = await person(browser, request, EVIL);
  a = await person(browser, request, 'Alice Anderson');
  await expect(a.page.getByTestId('home-name')).toHaveText('Alice Anderson');
  const calls: string[] = [];
  // The app's own background calls carry nothing typed: only they may happen, and their bodies are checked.
  const background = ['me', 'inbox', 'dir/people', 'arc/key'].map((p) => `/api/account/${p}`);
  const onRequest = (r: { url(): string; postData(): string | null }) => {
    if (!r.url().includes('/api/')) return;
    const body = r.postData() ?? '';
    if (!background.includes(new URL(r.url()).pathname) || /zoe|zzzz/.test(body) || body.includes(b.u.handle.slice(0, 7))) calls.push(`${r.url()} ${body}`);
  };
  a.page.on('request', onRequest);
  const f = a.page.getByTestId('people-search');
  await f.pressSequentially('zoe mul');
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toContainText(NAME);
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toContainText(`@${b.u.handle}`);
  await f.fill('');
  await f.pressSequentially(b.u.handle.slice(0, 7));
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toBeVisible();
  await f.fill('zzzzqq');
  await expect(a.page.getByTestId('search-none')).toBeVisible();
  a.page.off('request', onRequest);
  expect(calls).toEqual([]);
});

test('the directory is in memory only: no IndexedDB or Cache Storage holds the name', async () => {
  await a.page.getByTestId('people-search').fill('zoe');
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toBeVisible();
  const dump = await a.page.evaluate(async () => {
    const out: string[] = [];
    for (const d of await indexedDB.databases()) {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const r = indexedDB.open(d.name!);
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      for (const n of Array.from(db.objectStoreNames)) {
        const rows = await new Promise<unknown[]>((res, rej) => {
          const r = db.transaction(n).objectStore(n).getAll();
          r.onsuccess = () => res(r.result);
          r.onerror = () => rej(r.error);
        });
        out.push(JSON.stringify(rows, (_k, v) => (v instanceof ArrayBuffer || ArrayBuffer.isView(v) ? Array.from(new Uint8Array(v instanceof ArrayBuffer ? v : v.buffer)).join(',') : v)));
      }
      db.close();
    }
    for (const k of await caches.keys()) for (const r of await (await caches.open(k)).keys()) out.push(r.url);
    return out.join('\n');
  });
  expect(dump).not.toContain(NAME);
  expect(dump).not.toContain('Müller');
});

test('a hostile name is literal text in the header and in results; no CSP or Trusted Types violation', async () => {
  await expect(c.page.getByTestId('home-name')).toHaveText(EVIL);
  expect(await c.page.locator('[data-testid="home-name"] img').count()).toBe(0);
  await a.page.getByTestId('people-search').fill(c.u.handle);
  await expect(a.page.getByTestId(`person-${c.u.handle}`)).toContainText(EVIL);
  expect(await a.page.locator('[data-testid="people"] img').count()).toBe(0);
  expect(await violations(a)).toEqual([]);
  expect(await violations(c)).toEqual([]);
});

test('B blocks A: A no longer finds B after a reload; B still finds A', async ({ request }) => {
  const list = async (p: P) => {
    const r = await apiPost(request, '/api/account/dir/people', p.u.token);
    return ((await r.json()) as { people: { acc: string; handle: string }[] }).people;
  };
  const accA = (await list(b)).find((e) => e.handle === a.u.handle)!.acc;
  expect((await apiPost(request, '/api/account/block', b.u.token, { acc: accA, on: true })).ok()).toBe(true);
  await a.page.reload();
  await a.page.getByTestId('people-search').fill(b.u.handle.slice(0, 7));
  await expect(a.page.getByTestId('search-none')).toBeVisible();
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toHaveCount(0);
  await b.page.reload();
  await b.page.getByTestId('people-search').fill(a.u.handle);
  await expect(b.page.getByTestId(`person-${a.u.handle}`)).toContainText('Alice Anderson');
});

test('log out drops the directory: the next login fetches it again', async () => {
  await a.page.getByTestId('go-settings').click();
  await a.page.getByTestId('logout').click();
  await expect(a.page.getByTestId('landing')).toBeVisible();
  await a.page.getByTestId('go-login').click();
  const fetched = a.page.waitForRequest((r) => r.url().endsWith('/api/account/dir/people'));
  await a.page.getByTestId('login-passkey').click();
  await fetched;
  await expect(a.page.getByTestId('home-name')).toHaveText('Alice Anderson');
});

test('the name can be changed in Settings', async () => {
  await a.page.getByTestId('go-settings').click();
  await expect(a.page.getByTestId('name-input')).toHaveValue('Alice Anderson');
  await a.page.getByTestId('name-input').fill('Alice  Brown');
  await a.page.getByTestId('name-save').click();
  await expect(a.page.getByTestId('name-saved')).toBeVisible();
  await expect(a.page.getByTestId('home-name')).toHaveText('Alice Brown');
});

test('at 375px a 40-character name never hides the @handle (chat list and chat header, I53)', async ({ browser, request }) => {
  const d = await person(browser, request, 'W'.repeat(40));
  try {
    await a.page.setViewportSize({ width: 375, height: 812 });
    await a.page.goto('/');
    await a.page.getByTestId('people-search').fill(d.u.handle);
    await a.page.getByTestId(`person-${d.u.handle}`).click();
    const h2 = a.page.locator('[data-testid="chat"] h2');
    const handle = a.page.locator('[data-testid="chat-handle"] span.shrink-0');
    await expect(handle).toHaveText(`@${d.u.handle}`);
    const [hb, box] = [(await h2.boundingBox())!, (await handle.boundingBox())!];
    expect(box.x).toBeGreaterThanOrEqual(hb.x - 1);
    expect(box.x + box.width).toBeLessThanOrEqual(hb.x + hb.width + 1);
    expect(box.x + box.width).toBeLessThanOrEqual(375);
  } finally {
    await d.page.context().close();
  }
});
