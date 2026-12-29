import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, outboxBody, outboxCode, randomUser, signup, testInvite } from './helpers.ts';

// Step 7 done-when: a friend is found from the address book, and after the local data is wiped the last
// 30 days come back from the server's history bundles.
test.describe.configure({ mode: 'serial', timeout: 180_000 });

async function person(browser: Browser, request: Parameters<typeof signup>[1]) {
  const page = await (await browser.newContext()).newPage();
  await addAuthenticator(page);
  const u = await signup(page, request, await testInvite(request), randomUser());
  return { page, u };
}

let a: { page: Page; u: Awaited<ReturnType<typeof signup>> };
let b: typeof a;

test.afterAll(async () => {
  await a?.page.context().close();
  await b?.page.context().close();
});

test('A finds B in a contacts file and opens the chat; the server never sees an address (I39)', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request);
  const bodies: string[] = [];
  a.page.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  await a.page.getByTestId('find-friends-open').click();
  const vcf = ['BEGIN:VCARD', 'VERSION:3.0', 'FN:B', `EMAIL;TYPE=HOME:${b.u.email.toUpperCase()}`, 'END:VCARD', 'BEGIN:VCARD', 'FN:Nobody', 'EMAIL:nobody@example.test', 'END:VCARD'].join('\r\n');
  await a.page.getByTestId('contacts-file').setInputFiles({ name: 'contacts.vcf', mimeType: 'text/vcard', buffer: Buffer.from(vcf) });
  await expect(a.page.getByTestId(`contact-${b.u.handle}`)).toBeVisible();
  expect(bodies.some((x) => x.includes('@'))).toBe(false);
  await a.page.getByTestId(`contact-${b.u.handle}`).click();
  await expect(a.page.getByTestId('chat-handle')).toContainText(`@${b.u.handle}`);
});

test('after the local data is wiped and A recovers, the chat history comes back from the bundles', async ({ request }) => {
  await a.page.getByTestId('msg-input').fill('remember this');
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg')).toHaveAttribute('data-st', 'sent');
  await expect(b.page.getByTestId(`chat-${a.u.handle}`)).toBeVisible({ timeout: 20_000 });
  await b.page.getByTestId(`chat-${a.u.handle}`).click();
  await b.page.getByTestId('msg-input').fill('and this reply');
  await b.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg-text').last()).toHaveText('and this reply', { timeout: 20_000 });

  // The app going to the background uploads today's bundle; only ciphertext goes up (I1).
  const put = a.page.waitForResponse((r) => r.url().endsWith('/api/account/arc/put') && r.ok(), { timeout: 15_000 });
  const sent: string[] = [];
  a.page.on('request', (r) => r.url().endsWith('/api/account/arc/put') && sent.push(r.postData() ?? ''));
  await a.page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await put;
  expect(sent.some((x) => x.includes('remember'))).toBe(false);

  // Everything on the device goes: keys, chats, history.
  await a.page.evaluate(
    () =>
      new Promise<void>((res, rej) => {
        const q = indexedDB.deleteDatabase('karachat');
        q.onsuccess = () => res();
        q.onerror = () => rej(q.error);
      }),
  );
  await a.page.reload();
  await expect(a.page.getByTestId('kcore-status')).toHaveAttribute('data-state', 'no_account');
  await a.page.getByTestId('go-login').click();
  await expect(a.page.getByTestId('recover')).toBeVisible();
  const prev = await outboxBody(request, a.u.email);
  await a.page.getByTestId('recover-email').fill(a.u.email);
  await a.page.getByTestId('recover-start').click();
  await a.page.getByTestId('recover-code').fill(await outboxCode(request, a.u.email, prev));
  await a.page.getByTestId('recover-words').fill(a.u.words.join(' '));
  // Recovery starts a new archive epoch and files its sealed key.
  const ark = a.page.waitForResponse((r) => r.url().endsWith('/api/account/arc/key') && r.ok(), { timeout: 30_000 });
  await a.page.getByTestId('recover-submit').click();
  await ark;

  await expect(a.page.getByTestId(`chat-${b.u.handle}`)).toBeVisible({ timeout: 20_000 });
  await a.page.getByTestId(`chat-${b.u.handle}`).click();
  await expect(a.page.getByTestId('msg-text')).toHaveText(['remember this', 'and this reply']);
});
