import { expect, type APIRequestContext, type Page } from '@playwright/test';
import { randomBytes } from 'node:crypto';

// The fake backend (e2e/fake-api.ts) serves the test hooks directly on 8787; /api goes through the Vite proxy.
export const FAKE = 'http://localhost:8787';

/** CDP virtual authenticator: CTAP2, platform (internal), resident keys, user verification always passes. */
export async function addAuthenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return cdp;
}

export async function testInvite(request: APIRequestContext, admin = false): Promise<string> {
  const r = await request.post(`${FAKE}/__test/invite`, { data: admin ? { admin: true } : {} });
  expect(r.ok()).toBe(true);
  return ((await r.json()) as { token: string }).token;
}

/** Waits for a new message to `to` (different from `prev`) and returns its 6-digit code. */
export async function outboxCode(request: APIRequestContext, to: string, prev = ''): Promise<string> {
  let body = '';
  await expect
    .poll(async () => {
      const r = await request.get(`${FAKE}/__test/outbox?to=${encodeURIComponent(to)}`);
      body = r.ok() ? await r.text() : '';
      return body !== '' && body !== prev && /\b\d{6}\b/.test(body);
    })
    .toBe(true);
  return body.match(/\b\d{6}\b/)![0];
}
export async function outboxBody(request: APIRequestContext, to: string): Promise<string> {
  const r = await request.get(`${FAKE}/__test/outbox?to=${encodeURIComponent(to)}`);
  return r.ok() ? r.text() : '';
}

export const randomUser = () => {
  const handle = 'u' + randomBytes(5).toString('hex');
  return { handle, email: `${handle}@example.test`, name: `Fan ${handle}` };
};

export const apiPost = (request: APIRequestContext, path: string, token: string, data: unknown = {}) =>
  request.post(path, { headers: { 'X-KC-Session': token }, data });

/** Signup through the UI from an invite link up to the 24 words (nothing is on the server yet). Returns the words. */
export async function signupToWords(page: Page, request: APIRequestContext, invite: string, u: ReturnType<typeof randomUser>) {
  await page.goto(`/#/invite/${invite}`);
  await expect(page).toHaveURL(/#\/signup$/); // the token left the address bar
  await page.getByTestId('handle').fill(u.handle);
  await page.getByTestId('email').fill(u.email);
  const prevMail = await outboxBody(request, u.email); // a restarted signup must wait for the new codes
  await page.getByTestId('signup-start').click();
  await page.getByTestId('email-code').fill(await outboxCode(request, u.email, prevMail));
  await page.getByTestId('email-verify').click();
  await expect(page.getByTestId('word')).toHaveCount(24);
  return page.getByTestId('word').allTextContents();
}

/** Full signup through the UI from an invite link. Returns the user, the 24 words and the first session token. */
export async function signup(page: Page, request: APIRequestContext, invite: string, u = randomUser()) {
  const complete = page.waitForResponse((r) => r.url().endsWith('/api/auth/signup/complete'));
  // The first KeyPackages upload runs after signup; until it lands nobody can start a chat with this user.
  const keys = page.waitForResponse((r) => r.url().endsWith('/api/account/keys/upload') && r.ok(), { timeout: 30_000 });
  const words = await signupToWords(page, request, invite, u);
  await page.getByTestId('words-done').click();
  for (const f of await page.locator('input[data-testid^="confirm-"]').all()) {
    const n = Number((await f.getAttribute('data-testid'))!.slice('confirm-'.length));
    await f.fill(words[n - 1]);
  }
  await page.getByTestId('confirm-words').click();
  const token = ((await (await complete).json()) as { token: string }).token;
  await expect(page.getByTestId('home-handle')).toHaveText(`@${u.handle}`);
  await expect(page.getByTestId('name-prompt')).toBeVisible(); // an unnamed account is held at the prompt
  await page.getByTestId('name-input').fill(u.name);
  await page.getByTestId('name-save').click();
  await expect(page.getByTestId('home-name')).toHaveText(u.name);
  await expect(page.getByTestId('name-prompt')).toHaveCount(0);
  await keys;
  return { ...u, words, token };
}

/** Opens the 1:1 with someone from the home screen, by typing part of their name. */
export async function openChat(page: Page, handle: string) {
  await page.getByTestId('people-search').fill(handle.slice(0, 6));
  await page.getByTestId(`person-${handle}`).or(page.getByTestId(`chat-${handle}`)).click();
  await expect(page.getByTestId('chat-handle')).toContainText(`@${handle}`);
}

/** `to` accepts the message request `from` sent, and `from`'s open chat notices. Both are on: `to` home, `from` the chat. */
export async function accept(to: Page, from: Page, fromHandle: string) {
  await to.getByTestId(`accept-${fromHandle}`).click({ timeout: 25_000 });
  await expect(to.getByTestId('requests')).toHaveCount(0);
  await expect(from.getByTestId('request-waiting')).toHaveCount(0, { timeout: 45_000 });
}
