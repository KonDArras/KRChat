import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, openChat, randomUser, signup, testInvite } from './helpers.ts';

// The home screen and message requests.
test.describe.configure({ mode: 'serial', timeout: 120_000 });
const SLOW = { timeout: 25_000 };

async function person(browser: Browser, request: Parameters<typeof signup>[1], admin = false) {
  const page = await (await browser.newContext()).newPage();
  await addAuthenticator(page);
  return { page, u: await signup(page, request, await testInvite(request, admin), randomUser()) };
}
let a: { page: Page; u: Awaited<ReturnType<typeof signup>> };
let b: typeof a;
test.afterAll(async () => {
  for (const p of [a, b]) await p?.page.context().close();
});
const send = async (p: Page, text: string) => {
  await p.getByTestId('msg-input').fill(text);
  await p.getByTestId('msg-send').click();
};

test('everyone is listed; a few letters find someone; the first message is a request and the next one waits', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request, true);
  await a.page.reload(); // resumes by itself and loads the list again
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toBeVisible(SLOW);
  await openChat(a.page, b.u.handle);
  await send(a.page, 'hello?');
  await expect(a.page.getByTestId('request-waiting')).toBeVisible(SLOW);
  await a.page.getByTestId('msg-input').fill('more');
  await expect(a.page.getByTestId('msg-send')).toBeDisabled();

  await expect(b.page.getByTestId('requests').getByTestId(`chat-${a.u.handle}`)).toBeVisible(SLOW);
  await b.page.getByTestId(`accept-${a.u.handle}`).click();
  await expect(b.page.getByTestId('chat-list').getByTestId(`chat-${a.u.handle}`)).toBeVisible();
  await expect(a.page.getByTestId('msg-send')).toBeEnabled({ timeout: 45_000 });
  await a.page.getByTestId('msg-send').click();
  await b.page.getByTestId(`chat-${a.u.handle}`).click();
  await expect(b.page.getByTestId('msg-text')).toHaveText(['hello?', 'more'], SLOW);
});

test('the admin page is a full table on a computer and fits a phone', async () => {
  await b.page.getByTestId('app-name').click();
  await b.page.getByTestId('go-admin').click();
  await expect(b.page.getByTestId('admin-relay-note')).toBeVisible();
  await b.page.setViewportSize({ width: 1440, height: 900 });
  await b.page.getByTestId(`admin-row-${a.u.handle}`).click();
  await expect(b.page.getByTestId('admin-status')).toHaveAttribute('data-status', 'active');
  await expect(b.page.getByRole('columnheader', { name: 'Invited by' })).toBeVisible();
  expect((await b.page.getByTestId('admin').boundingBox())!.width).toBeGreaterThan(900);
  await b.page.setViewportSize({ width: 375, height: 700 });
  await expect(b.page.getByRole('columnheader', { name: 'Invited by' })).toBeHidden();
  expect(await b.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
