import { readFile } from 'node:fs/promises';
import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite, openChat, accept } from './helpers.ts';

// Step 9 slice C: a file over 25 MB goes device to device. Nothing of it reaches the server; the
// receiver checks every piece against the hash list MLS carried, then saves the exact bytes.
test.describe.configure({ mode: 'serial', timeout: 240_000 });

async function person(browser: Browser, request: Parameters<typeof signup>[1]) {
  const page = await (await browser.newContext({ acceptDownloads: true })).newPage();
  await addAuthenticator(page);
  page.on('dialog', (d) => void d.accept());
  const u = await signup(page, request, await testInvite(request), randomUser());
  return { page, u };
}
let a: { page: Page; u: Awaited<ReturnType<typeof signup>> };
let b: typeof a;
test.afterAll(async () => {
  await a?.page.context().close();
  await b?.page.context().close();
});

test('A sends a 26 MB file device to device; B downloads, checks and saves the same bytes; then deletes it', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request);
  await openChat(a.page, b.u.handle);
  await a.page.getByTestId('msg-input').fill('big file coming');
  await a.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId(`chat-${a.u.handle}`)).toBeVisible({ timeout: 20_000 });
  await accept(b.page, a.page, a.u.handle);
  await b.page.getByTestId(`chat-${a.u.handle}`).click();

  const size = 26 * 1024 * 1024 + 123;
  const data = Buffer.alloc(size);
  for (let i = 0; i + 4 <= size; i += 4) data.writeUInt32LE((i * 2654435761) >>> 0, i);
  const bodies: number[] = [];
  for (const p of [a.page, b.page]) p.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postDataBuffer()?.length ?? 0));
  await a.page.getByTestId('file-input').setInputFiles({ name: 'film.bin', mimeType: 'application/octet-stream', buffer: data });
  await expect(a.page.getByTestId('msg-p2p')).toHaveAttribute('data-have', 'true', { timeout: 60_000 });
  await expect(a.page.getByTestId('msg').last()).toHaveAttribute('data-st', 'sent');

  await expect(b.page.getByTestId('msg-p2p')).toBeVisible({ timeout: 20_000 });
  await expect(b.page.getByTestId('msg-p2p')).toContainText('film.bin');
  await b.page.getByTestId('p2p-get').click();
  await expect(b.page.getByTestId('msg-p2p')).toHaveAttribute('data-have', 'true', { timeout: 150_000 });
  // The file never went through the server: no API request was anywhere near its size.
  expect(Math.max(...bodies)).toBeLessThan(64 * 1024);

  const [dl] = await Promise.all([b.page.waitForEvent('download'), b.page.getByTestId('p2p-save').click()]);
  expect(dl.suggestedFilename()).toBe('film.bin');
  const got = await readFile((await dl.path())!);
  expect(got.length).toBe(size);
  expect(got.equals(data)).toBe(true);

  await b.page.getByTestId('p2p-delete').click();
  await expect(b.page.getByTestId('p2p-get')).toBeVisible();
});
