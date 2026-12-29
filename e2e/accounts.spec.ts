import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, apiPost, outboxBody, outboxCode, randomUser, signup, signupToWords, testInvite } from './helpers.ts';

// One account story per project, in order: few signups keep the fake backend's per-IP caps happy.
test.describe.configure({ mode: 'serial' });

async function newUserPage(browser: Browser): Promise<Page> {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await addAuthenticator(page);
  return page;
}

let admin: Page;
let adminUser: Awaited<ReturnType<typeof signup>>;
let user: Page;
let userAcc: Awaited<ReturnType<typeof signup>>;
let userInvite = '';

test.afterAll(async () => {
  await admin?.context().close();
  await user?.context().close();
});

test('signup from the bootstrap invite (admin)', async ({ browser, request }) => {
  admin = await newUserPage(browser);
  adminUser = await signup(admin, request, await testInvite(request, true));
  await expect(admin.getByTestId('go-admin')).toBeVisible();
  await admin.getByTestId('go-settings').click(); // the status rows live in Settings once logged in
  await expect(admin.getByTestId('kcore-status')).toHaveAttribute('data-state', 'ready');
  await admin.getByTestId('app-name').click();
});

test('app closed on the words screen: nothing was created, the same invite and details work again', async ({ browser, request }) => {
  const page = await newUserPage(browser);
  const calls: string[] = [];
  page.on('request', (r) => calls.push(new URL(r.url()).pathname));
  const invite = await testInvite(request);
  const u = randomUser();
  const first = await signupToWords(page, request, invite, u);
  expect(calls.filter((p) => p === '/api/auth/signup/passkey' || p === '/api/auth/signup/complete')).toEqual([]);
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByTestId('words-download').click()]);
  expect(dl.suggestedFilename()).toBe(`karachat-recovery-${u.handle}.txt`);
  const file = await (await dl.createReadStream()).toArray();
  expect(Buffer.concat(file).toString('utf8')).toContain(first.join(' '));
  await expect(page.getByTestId('signup')).toContainText(/throw away the words/);

  await page.reload(); // the words are gone with the page, like a killed app
  await expect(page.getByTestId('word')).toHaveCount(0);
  const done = await signup(page, request, invite, u); // same invite, handle and email: none was taken
  expect(done.words).not.toEqual(first);
  await page.context().close();
});

test('signup confirmed with the downloaded file instead of typed words', async ({ browser, request }) => {
  const page = await newUserPage(browser);
  const u = randomUser();
  await signupToWords(page, request, await testInvite(request), u);
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByTestId('words-download').click()]);
  const file = Buffer.concat(await (await dl.createReadStream()).toArray());
  await page.getByTestId('words-done').click();
  // A file with other words is refused before any passkey is asked for.
  const last = file.toString('utf8').trim().split('\n').pop()!.split(' ');
  last[0] = last[0] === 'zoo' ? 'abandon' : 'zoo';
  await page.getByTestId('words-file').setInputFiles({ name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from(last.join(' ')) });
  await expect(page.getByRole('alert')).toContainText(/don't match/);
  await page.getByTestId('words-file').setInputFiles({ name: dl.suggestedFilename(), mimeType: 'text/plain', buffer: file });
  await expect(page.getByTestId('home-handle')).toHaveText(`@${u.handle}`);
  await page.context().close();
});

test('logout, then login with the passkey and the device key', async () => {
  await admin.getByTestId('go-settings').click();
  await admin.getByTestId('logout').click();
  await expect(admin.getByTestId('landing')).toBeVisible();
  await admin.reload(); // log out sticks: no resume
  await expect(admin.getByTestId('landing')).toBeVisible();
  await expect(admin.getByTestId('home-handle')).toHaveCount(0);
  await admin.getByTestId('go-login').click();
  const finish = admin.waitForResponse((r) => r.url().endsWith('/api/auth/login/finish'));
  await admin.getByTestId('login-passkey').click();
  expect((await finish).status()).toBe(200);
  await expect(admin.getByTestId('home-handle')).toHaveText(`@${adminUser.handle}`);
  await admin.reload(); // the flag is cleared: this device stays logged in
  await expect(admin.getByTestId('home-handle')).toHaveText(`@${adminUser.handle}`);
});

test('invites: create, copy link, list, revoke; a revoked link gives the generic error', async ({ browser }) => {
  await admin.getByTestId('go-settings').click();
  await admin.getByTestId('invite-create').click();
  const link = await admin.getByTestId('invite-link').inputValue();
  expect(link).toMatch(/\/#\/invite\/[A-Za-z0-9_-]{22}$/);
  await expect(admin.getByTestId('invite')).toHaveCount(1);
  await admin.getByTestId('invite-revoke').click();
  await expect(admin.getByTestId('invite')).toHaveCount(0);

  const p = await (await browser.newContext()).newPage();
  await p.goto(link.replace(/^https?:\/\/[^/]+/, ''));
  await expect(p.getByTestId('invite-invalid')).toBeVisible();
  await expect(p.getByTestId('handle')).toHaveCount(0);
  await p.context().close();

  await admin.getByTestId('invite-create').click();
  await expect(admin.getByTestId('invite-link')).not.toHaveValue(link); // not the revoked one still on screen
  userInvite = (await admin.getByTestId('invite-link').inputValue()).split('/#/invite/')[1];
});

test('a second user signs up with that invite; reusing or garbling it gives the generic error', async ({ browser, request }) => {
  user = await newUserPage(browser);
  userAcc = await signup(user, request, userInvite);
  for (const bad of [userInvite, 'A'.repeat(22), 'short']) {
    const p = await (await browser.newContext()).newPage();
    await p.goto(`/#/invite/${bad}`);
    await expect(p.getByTestId('invite-invalid')).toBeVisible();
    await p.context().close();
  }
});

test('storage wiped: recover with the words and an email code; the old device token is dead', async ({ request }) => {
  await user.evaluate(
    () =>
      new Promise<void>((res, rej) => {
        const q = indexedDB.deleteDatabase('karachat');
        q.onsuccess = () => res();
        q.onerror = () => rej(q.error);
      }),
  );
  await user.reload();
  await expect(user.getByTestId('kcore-status')).toHaveAttribute('data-state', 'no_account');
  await user.getByTestId('go-login').click();
  await expect(user.getByTestId('recover')).toBeVisible(); // no kcore account -> recovery
  const prev = await outboxBody(request, userAcc.email);
  await user.getByTestId('recover-email').fill(userAcc.email);
  await user.getByTestId('recover-start').click();
  await user.getByTestId('recover-code').fill(await outboxCode(request, userAcc.email, prev));
  // The saved file instead of typing (the typed path is in history.spec.ts): a wrong file is refused, the right one fills the box.
  const txt = (body: string) => ({ name: 'karachat-recovery.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
  await user.getByTestId('recover-file').setInputFiles(txt('not a recovery code'));
  await expect(user.getByRole('alert')).toContainText(/24-word/);
  await user.getByTestId('recover-file').setInputFiles(txt(`KaraChat recovery code\n\n${userAcc.words.map((w, i) => `${i + 1}. ${w}`).join('\n')}\n\n${userAcc.words.join(' ')}\n`));
  await expect(user.getByTestId('recover-words')).toHaveValue(userAcc.words.join(' '));
  const complete = user.waitForResponse((r) => r.url().endsWith('/api/auth/recover/complete'));
  await user.getByTestId('recover-submit').click();
  const fresh = ((await (await complete).json()) as { token: string }).token;
  await expect(user.getByTestId('home-handle')).toHaveText(`@${userAcc.handle}`);
  expect((await apiPost(request, '/api/account/me', userAcc.token)).status()).toBe(401);
  expect((await apiPost(request, '/api/account/me', fresh)).status()).toBe(200);
  userAcc.token = fresh;
});

test('admin disables the user with a step-up; the user device can no longer open a session', async ({ request }) => {
  await admin.getByTestId('app-name').click();
  await admin.getByTestId('go-admin').click();
  await admin.getByTestId('admin-handle').fill(userAcc.handle);
  await admin.getByTestId('admin-lookup').click();
  await expect(admin.getByTestId('admin-status')).toHaveAttribute('data-status', 'active');
  admin.once('dialog', (d) => void d.accept());
  await admin.getByTestId('admin-disable').click();
  await expect(admin.getByTestId('admin-done')).toBeVisible();
  expect((await apiPost(request, '/api/account/me', userAcc.token)).status()).toBe(401);
  await expect(admin.getByTestId('admin-status')).toHaveAttribute('data-status', 'disabled');
  // and the app notices: the next session call (a click, or the inbox poll) sends the user to login
  const settings = user.getByTestId('go-settings');
  if (await settings.isVisible()) await settings.click().catch(() => {});
  await expect(user.getByTestId('login')).toBeVisible();
});

test('admin deletes their own account with confirm + step-up; the device is reset', async ({ request }) => {
  await admin.getByTestId('app-name').click();
  await admin.getByTestId('go-settings').click();
  await admin.getByTestId('delete-start').click();
  await expect(admin.getByTestId('delete-confirm')).toBeDisabled();
  await admin.getByTestId('delete-handle').fill(adminUser.handle);
  const del = admin.waitForResponse((r) => r.url().endsWith('/api/account/delete'));
  await admin.getByTestId('delete-confirm').click();
  expect((await del).status()).toBe(200);
  await expect(admin.getByTestId('landing')).toBeVisible();
  await expect(admin.getByTestId('kcore-status')).toHaveAttribute('data-state', 'no_account');
  expect((await apiPost(request, '/api/account/me', adminUser.token)).status()).toBe(401);
});
