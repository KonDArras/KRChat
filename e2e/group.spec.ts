import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite, openChat } from './helpers.ts';

// Step 6: three people, real kcore, the real handlers on the fake backend. Polls are 10 s apart.
test.describe.configure({ mode: 'serial', timeout: 120_000 });

type P = { page: Page; u: Awaited<ReturnType<typeof signup>> };
async function person(browser: Browser, request: Parameters<typeof signup>[1]): Promise<P> {
  const page = await (await browser.newContext()).newPage();
  await addAuthenticator(page);
  const u = await signup(page, request, await testInvite(request), randomUser());
  return { page, u };
}
const SLOW = { timeout: 25_000 };
let a: P, b: P, c: P;

test.afterAll(async () => {
  for (const p of [a, b, c]) await p?.page.context().close();
});

test('A makes a group with B and C; everyone sees its name and who wrote what', async ({ browser, request }) => {
  [a, b, c] = [await person(browser, request), await person(browser, request), await person(browser, request)];
  const bodies: string[] = [];
  a.page.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  await a.page.getByTestId('new-group').click();
  await a.page.getByTestId('group-name').fill('Crew Olé');
  for (const p of [b, c]) await a.page.getByTestId(`pick-${p.u.handle}`).check();
  await a.page.getByTestId('group-create').click();
  await expect(a.page.getByTestId('chat-handle')).toHaveText('Crew Olé');
  expect(bodies.some((x) => x.includes('Crew'))).toBe(false); // the name goes inside MLS only (I1)

  for (const p of [b, c]) {
    await expect(p.page.getByTestId('chat-Crew Olé')).toBeVisible(SLOW);
    await p.page.getByTestId('chat-Crew Olé').click();
  }
  await c.page.getByTestId('msg-input').fill('hello crew');
  await c.page.getByTestId('msg-send').click();
  await a.page.getByTestId('chat-back').click();
  await a.page.getByTestId('chat-Crew Olé').click();
  for (const p of [a, b]) {
    await expect(p.page.getByTestId('msg-text').last()).toHaveText('hello crew', SLOW);
    await expect(p.page.getByTestId('msg-from').last()).toHaveText(`@${c.u.handle}`);
  }
});

test('only admins see the member controls; A removes C, and C can no longer send', async () => {
  await b.page.getByTestId('chat-members').click();
  await expect(b.page.getByTestId(`member-${a.u.handle}`)).toContainText(/admin/);
  await expect(b.page.getByTestId(`remove-${c.u.handle}`)).toHaveCount(0);

  await a.page.getByTestId('chat-members').click();
  await a.page.getByTestId(`remove-${c.u.handle}`).click();
  await expect(a.page.getByTestId(`member-${c.u.handle}`)).toHaveCount(0, SLOW);
  await a.page.getByTestId('msg-input').fill('without C');
  await a.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId('msg-text').last()).toHaveText('without C', SLOW);

  await c.page.getByTestId('msg-input').fill('still here?');
  await c.page.getByTestId('msg-send').click();
  await expect(c.page.getByTestId('chat-gone')).toBeVisible(SLOW);
  await expect(c.page.getByTestId('msg-send')).toBeDisabled();
  await c.page.waitForTimeout(12_000);
  await expect(c.page.getByText('without C')).toHaveCount(0);
});

test('B leaves; A stays alone and the group says so', async () => {
  b.page.on('dialog', (d) => void d.accept());
  await b.page.getByTestId('group-leave').click();
  await expect(b.page.getByTestId('home')).toBeVisible();
  await a.page.getByTestId('msg-input').fill('anyone?');
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('chat-gone')).toBeVisible(SLOW);
});

test('1:1 features: reply, reaction, read ticks and delete-for-everyone', async () => {
  await a.page.getByTestId('chat-back').click();
  await openChat(a.page, b.u.handle);
  await a.page.getByTestId('msg-input').fill('question?');
  await a.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId(`chat-${a.u.handle}`)).toBeVisible(SLOW);
  await b.page.getByTestId(`chat-${a.u.handle}`).click();
  // B has it open: A's tick goes to read.
  await expect(a.page.getByTestId('ticks')).toHaveAttribute('data-st', 'read', SLOW);

  await b.page.getByTestId('msg').first().locator('button').first().click();
  await b.page.getByTestId('react-👍').click();
  await expect(b.page.getByTestId('msg-reacts')).toHaveText('👍');
  await b.page.getByTestId('msg-reply').click(); // the actions stay open after a reaction
  await expect(b.page.getByTestId('reply-to')).toContainText('question?');
  await b.page.getByTestId('msg-input').fill('answer');
  await b.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg-reacts')).toHaveText('👍', SLOW);
  await expect(a.page.getByTestId('msg-quote')).toContainText('question?', SLOW);

  await a.page.getByTestId('msg').first().locator('button').first().click();
  await a.page.getByTestId('msg-delete').click();
  await expect(b.page.getByTestId('msg-deleted')).toBeVisible(SLOW);
  await expect(b.page.getByText('question?')).toHaveCount(0);
});

test('block: B blocks A; A\'s messages stop arriving and A can no longer start a chat or a group with B', async () => {
  await b.page.getByTestId('chat-block').click(); // the confirm is accepted by the handler from the leave test
  await expect(b.page.getByTestId('chat-blocked')).toBeVisible();
  await a.page.getByTestId('msg-input').fill('are you there');
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.locator('[data-testid="msg"][data-mine="true"]').last()).toHaveAttribute('data-st', 'sent');
  await b.page.waitForTimeout(12_000);
  await expect(b.page.getByText('are you there')).toHaveCount(0);
  await a.page.getByTestId('chat-back').click();
  await a.page.getByTestId('new-group').click();
  await a.page.getByTestId('group-name').fill('Nope');
  // B is gone from A's people and pickers (I54); the server refuses a hand-made request too (backend/lib/chat.test.ts).
  await expect(a.page.locator('[data-testid^="pick-"]').first()).toBeVisible();
  await expect(a.page.getByTestId(`pick-${b.u.handle}`)).toHaveCount(0, SLOW);
  await expect(a.page.getByTestId(`person-${b.u.handle}`)).toHaveCount(0);
});
