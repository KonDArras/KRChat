import { expect, test, type Page } from '@playwright/test';

const bootState = (p: Page) => p.getByTestId('kcore-status');
const REC = 'kc-state-v2';

// Read raw IndexedDB from the page (main thread, same origin as the worker).
const idbGet = (p: Page, key: string) =>
  p.evaluate(
    (k) =>
      new Promise<number[] | null>((res, rej) => {
        const r = indexedDB.open('karachat', 1);
        r.onerror = () => rej(r.error);
        r.onsuccess = () => {
          const g = r.result.transaction('kv').objectStore('kv').get(k);
          g.onsuccess = () => {
            const v = g.result;
            res(v === undefined ? null : v instanceof CryptoKey ? [v.extractable ? 1 : 0] : Array.from(JSON.stringify({ ...v, iv: [...v.iv], wrappedKey: [...v.wrappedKey], blob: [...v.blob] }), (c) => c.charCodeAt(0)));
          };
        };
      }),
    key,
  );

test('shell: name, kcore no_account across reloads, sw active', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByTestId('app-name')).toHaveText('KaraChat');
  await expect(bootState(page)).toHaveAttribute('data-state', 'no_account');
  await expect(page.getByTestId('sw-status')).toHaveAttribute('data-state', 'active');
  await page.reload();
  await expect(bootState(page)).toHaveAttribute('data-state', 'no_account');
  expect(await idbGet(page, REC)).toBeNull(); // boot alone stores nothing
});

// Dev project only: it imports the TS module by URL, which a production bundle does not expose.
test('I3: deleting the wrap key gives restore_failed and leaves state bytes unchanged', async ({ page }, info) => {
  test.skip(info.project.name !== 'dev', 'needs /src/kcore/client.ts');
  await page.goto('/');
  await expect(bootState(page)).toHaveAttribute('data-state', 'no_account');
  await page.evaluate(async () => {
    const u = '/src/kcore/client.ts';
    const c: { createAccount(a: string, d: string): Promise<unknown> } = await import(/* @vite-ignore */ u);
    const id = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    await c.createAccount(id(), id());
  });
  await page.reload();
  await expect(page).toHaveURL(/#\/login$/); // a made-up account: the server says log in
  await page.goto('/#/'); // the landing page shows the kcore status
  await expect(bootState(page)).toHaveAttribute('data-state', 'ready');
  const before = await idbGet(page, REC);
  expect(before).not.toBeNull();
  await page.evaluate(
    () =>
      new Promise<void>((res) => {
        const r = indexedDB.open('karachat', 1);
        r.onsuccess = () => {
          const tx = r.result.transaction('kv', 'readwrite');
          tx.objectStore('kv').delete('wrapKey');
          tx.oncomplete = () => {
            r.result.close();
            res();
          };
        };
      }),
  );
  await page.reload();
  await expect(bootState(page)).toHaveAttribute('data-state', 'restore_failed');
  expect(await idbGet(page, 'wrapKey')).toBeNull();
  expect(await idbGet(page, REC)).toEqual(before);
});
