import { expect, test, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite } from './helpers.ts';

// A device stays logged in. A launch resumes by signing a server challenge with the device key: no passkey prompt,
// the token lives in memory only, and a removed device lands on login with kcore still booted.
test.describe.configure({ mode: 'serial', timeout: 120_000 });

const SLOW = { timeout: 30_000 };
let a: Page, b: Page;
let user: Awaited<ReturnType<typeof signup>>;

test.afterAll(async () => {
  for (const p of [a, b]) await p?.context().close();
});

test('A signs up and links a second device B by 4 words', async ({ browser, request }) => {
  a = await (await browser.newContext()).newPage();
  await addAuthenticator(a);
  user = await signup(a, request, await testInvite(request), randomUser());
  b = await (await browser.newContext()).newPage();
  await addAuthenticator(b);
  await b.goto('/#/login');
  await b.getByTestId('recover-link').click(); // no account here: login sends it to recovery
  await b.getByTestId('link-start').click();
  const words = (await b.getByTestId('link-code').textContent())!.trim();
  a.on('dialog', (x) => void x.accept());
  b.on('dialog', (x) => void x.accept());
  await a.goto('/#/settings'); // a hash change, not a reload: the in-memory session stays
  await a.getByTestId('link-new-code').fill(words);
  await a.getByTestId('link-new-approve').click();
  await expect(a.getByTestId('link-new-done')).toBeVisible();
  await b.getByTestId('link-check').click();
  await expect(b.getByTestId('home-handle')).toHaveText(`@${user.handle}`, SLOW);
});

test('a reload resumes with no passkey prompt, and the token is nowhere on disk', async () => {
  await a.addInitScript(() => {
    const w = window as unknown as { __gets: number };
    w.__gets = 0;
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = (o) => ((w.__gets += 1), get(o));
  });
  const finish = a.waitForResponse((r) => r.url().endsWith('/api/auth/resume/finish'));
  await a.reload();
  const tok = ((await (await finish).json()) as { token: string }).token;
  await expect(a.getByTestId('home-handle')).toHaveText(`@${user.handle}`, SLOW);
  expect(await a.evaluate(() => (window as unknown as { __gets: number }).__gets)).toBe(0);

  const dump = await a.evaluate(async () => {
    const out: string[] = [JSON.stringify({ ...localStorage }), JSON.stringify({ ...sessionStorage }), document.cookie];
    const dec = new TextDecoder();
    const text = (v: unknown) =>
      JSON.stringify(v, (_k, x: unknown) => (x instanceof ArrayBuffer ? dec.decode(x) : ArrayBuffer.isView(x) ? dec.decode(x as Uint8Array) : x));
    for (const name of await caches.keys()) {
      const c = await caches.open(name);
      for (const req of await c.keys()) out.push(req.url, await (await c.match(req))!.clone().text());
    }
    for (const { name } of await indexedDB.databases()) {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const q = indexedDB.open(name!);
        q.onsuccess = () => res(q.result);
        q.onerror = () => rej(q.error);
      });
      for (const store of Array.from(db.objectStoreNames)) {
        const rows = await new Promise<unknown[]>((res, rej) => {
          const q = db.transaction(store).objectStore(store).getAll();
          q.onsuccess = () => res(q.result);
          q.onerror = () => rej(q.error);
        });
        out.push(text(rows));
      }
      db.close();
    }
    return out.join('\n');
  });
  expect(dump.length).toBeGreaterThan(0);
  expect(dump).not.toContain(tok);
  expect(dump).not.toContain(tok.split('.')[1]);
});

test('A removes device B with a step-up; B reloads onto login, kcore still booted (not sent to recovery)', async () => {
  await a.getByTestId('go-settings').click();
  await expect(a.getByTestId('device')).toHaveCount(2, SLOW);
  await a.getByTestId('device-remove').click();
  await expect(a.getByTestId('device')).toHaveCount(1, SLOW);
  await b.reload();
  await expect(b).toHaveURL(/#\/login$/, SLOW);
  await expect(b.getByTestId('login-passkey')).toBeEnabled(SLOW);
});
