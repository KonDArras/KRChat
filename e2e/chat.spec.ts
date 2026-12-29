import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite, openChat } from './helpers.ts';

// Step 5 slice A: two people, real kcore (OpenMLS in the worker), the real handlers on the fake backend.
// Two signups plus two 10 s poll cycles don't fit the default 30 s under a full parallel run.
test.describe.configure({ mode: 'serial', timeout: 120_000 });

async function person(browser: Browser, request: Parameters<typeof signup>[1]) {
  const page = await (await browser.newContext()).newPage();
  await addAuthenticator(page);
  const u = await signup(page, request, await testInvite(request), randomUser());
  return { page, u };
}

let a: { page: Page; u: Awaited<ReturnType<typeof signup>> };
let b: typeof a;
const evil = '<img src=x onerror="window.__x=1"> 👋 Olé';

test.afterAll(async () => {
  await a?.page.context().close();
  await b?.page.context().close();
});

test('A opens a chat with B by handle and sends; B receives it as plain text and replies', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request);
  await expect(a.page.getByTestId('chats-empty')).toBeVisible();

  // Only ciphertext goes to the server: the text never appears in any request body (I1).
  const bodies: string[] = [];
  a.page.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  await openChat(a.page, b.u.handle);
  await expect(a.page.getByTestId('chat-handle')).toContainText(`@${b.u.handle}`);
  await a.page.getByTestId('msg-input').fill(evil);
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg')).toHaveAttribute('data-st', 'sent');
  expect(bodies.some((x) => x.includes('Olé') || x.includes('onerror'))).toBe(false);

  // B's poll (10 s while visible) brings the Welcome and the message.
  await expect(b.page.getByTestId(`chat-${a.u.handle}`)).toBeVisible({ timeout: 20_000 });
  await b.page.getByTestId(`chat-${a.u.handle}`).click();
  await expect(b.page.getByTestId('msg-text')).toHaveText(evil);
  // Rendered as a text node only (I14): no element was made from it and nothing ran.
  expect(await b.page.getByTestId('msg-text').locator('img').count()).toBe(0);
  expect(await b.page.evaluate(() => (window as unknown as { __x?: number }).__x)).toBeUndefined();

  await b.page.getByTestId('msg-input').fill('hi back');
  await b.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg-text').last()).toHaveText('hi back', { timeout: 20_000 });
  await expect(a.page.getByTestId('msg')).toHaveCount(2);
  await expect(a.page.locator('[data-testid="msg"][data-mine="true"]')).toHaveCount(1);
});

test('opening the same handle again goes to the same chat, not a new one', async () => {
  await b.page.getByTestId('chat-back').click();
  await openChat(b.page, a.u.handle);
  await expect(b.page.getByTestId('msg')).toHaveCount(2);
});

test('both people see the same safety number, and one can mark it verified', async () => {
  const digits = async (p: Page) => {
    await p.getByTestId('safety-toggle').click();
    const n = await p.getByTestId('safety-number').getAttribute('aria-label');
    expect(n).toMatch(/^[0-9]{60}$/);
    return n;
  };
  const na = await digits(a.page);
  expect(await digits(b.page)).toBe(na);
  await expect(a.page.getByTestId('safety-state')).toHaveText(/Not verified/);
  await a.page.getByTestId('safety-mark').click();
  await expect(a.page.getByTestId('safety-state')).toHaveText(/Verified/);
  await expect(a.page.getByTestId('safety-unmark')).toBeVisible();
  await a.page.reload(); // the mark is saved in the sealed index; the reload resumes the session and reopens the chat
  await expect(a.page.getByTestId('safety-state')).toHaveText(/✓ Verified/);
  await expect(b.page.getByTestId('safety-state')).toHaveText(/Not verified/); // each side marks on its own
});

test('the worker refuses a message over 12,288 bytes of JSON before anything is sent (I6)', async () => {
  const sends: string[] = [];
  b.page.on('request', (r) => r.url().endsWith('/api/account/chat/send') && sends.push(r.url()));
  await b.page.getByTestId('msg-input').fill('\u0001'.repeat(4000));
  await b.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId('error')).toContainText(/too long/);
  expect(sends).toEqual([]);
  await expect(b.page.getByTestId('msg')).toHaveCount(2);
});

test('a search without a match says so', async () => {
  await b.page.getByTestId('chat-back').click();
  await b.page.getByTestId('people-search').fill('nobody_here');
  await expect(b.page.getByTestId('search-none')).toBeVisible();
});

test('a hidden page does not poll (I29)', async () => {
  const polls: string[] = [];
  a.page.on('request', (r) => r.url().endsWith('/api/account/inbox') && polls.push(r.url()));
  await a.page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await a.page.waitForTimeout(12_000);
  expect(polls).toEqual([]);
  await a.page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect.poll(() => polls.length).toBeGreaterThan(0);
});

test('notifications: Settings explains the state; a blocked browser gets no prompt', async () => {
  // Headless Chromium always reports "denied", even with the permission granted: the on/off flow is checked by hand.
  await b.page.getByTestId('go-settings').click();
  await expect(b.page.getByTestId('notify')).toHaveAttribute('data-state', 'denied');
  await expect(b.page.getByTestId('notify')).toContainText(/Blocked/);
  await expect(b.page.getByTestId('notify-on')).toHaveCount(0);
  await b.page.getByTestId('app-name').click();
  await expect(b.page.getByTestId('home')).toBeVisible();
  await expect(b.page.getByTestId('notify-banner')).toHaveCount(0);
});
