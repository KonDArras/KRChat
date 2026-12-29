import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite } from './helpers.ts';

// Step 6 done-when: a group of 5 where A uses a phone and a laptop at once (the laptop linked by 4 words, I37),
// and a removed member can't read new messages. Real kcore, the real handlers on the fake backend.
test.describe.configure({ mode: 'serial', timeout: 240_000 });

type P = { page: Page; u: Awaited<ReturnType<typeof signup>> };
const SLOW = { timeout: 30_000 };
async function context(browser: Browser) {
  const page = await (await browser.newContext()).newPage();
  await addAuthenticator(page);
  return page;
}
async function person(browser: Browser, request: Parameters<typeof signup>[1]): Promise<P> {
  const page = await context(browser);
  return { page, u: await signup(page, request, await testInvite(request), randomUser()) };
}
let a: P, laptop: Page, b: P, c: P, d: P, e: P;

test.afterAll(async () => {
  for (const p of [a?.page, laptop, b?.page, c?.page, d?.page, e?.page]) await p?.context().close();
});

/** Every string value in a JSON request body (I37a: none may hold a link word). */
const strings = (v: unknown): string[] =>
  typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v).flatMap(strings) : [];

test("A links a laptop by 4 words: approve on the phone with the passkey, finish with the laptop's own passkey", async ({ browser, request }) => {
  a = await person(browser, request);
  laptop = await context(browser);
  const bodies: string[] = [];
  for (const p of [a.page, laptop]) p.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  await laptop.goto('/#/login');
  await laptop.getByTestId('recover-link').click(); // no account here: login sends it to recovery
  await laptop.getByTestId('link-start').click();
  await expect(laptop.getByTestId('link-qr')).toBeVisible();
  const first = (await laptop.getByTestId('link-code').textContent())!.trim();
  expect(first).toMatch(/^[a-z]{3,8}( [a-z]{3,8}){3}$/);

  await a.page.goto('/#/settings');
  a.page.on('dialog', (x) => void x.accept());
  // Not 4 list words: kcore refuses them before anything is fetched (I37a).
  let gets = 0;
  a.page.on('request', (r) => r.url().includes('/link/get') && gets++);
  await a.page.getByTestId('link-new-code').fill(first.replace(/\S+$/, 'zzzzz'));
  await a.page.getByTestId('link-new-approve').click();
  await expect(a.page.getByTestId('link-new').getByTestId('error')).toBeVisible();
  expect(gets).toBe(0);
  // A mistyped (but real) last word: the phone can't tell, the laptop's box doesn't open and it needs new words.
  const w = first.split(' ');
  await a.page.getByTestId('link-new-code').fill([...w.slice(0, 3), w[3] === 'zoo' ? 'zone' : 'zoo'].join(' '));
  await a.page.getByTestId('link-new-approve').click();
  await expect(a.page.getByTestId('link-new-done')).toBeVisible();
  laptop.on('dialog', (x) => {
    expect(x.message()).toContain(`@${a.u.handle}`);
    void x.accept();
  });
  await laptop.getByTestId('link-check').click();
  await expect(laptop.getByTestId('error')).toBeVisible(SLOW);
  await laptop.getByTestId('link-start').click();
  const words = (await laptop.getByTestId('link-code').textContent())!.trim();
  expect(words).not.toBe(first);

  // The right words, in capitals with extra spaces.
  await a.page.getByTestId('link-new-code').fill(`  ${words.toUpperCase().split(' ').join('   ')} `);
  await a.page.getByTestId('link-new-approve').click();
  await expect(a.page.getByTestId('link-new-done')).toBeVisible();
  await laptop.getByTestId('link-check').click();
  await expect(laptop.getByTestId('home-handle')).toHaveText(`@${a.u.handle}`, SLOW);
  // I37a: no request from either device carried a link word.
  for (const ws of [first, words].map((x) => x.split(' ')))
    for (const body of bodies) for (const v of strings(body ? JSON.parse(body) : null)) expect(ws.some((x) => v.toLowerCase().split(/\s+/).includes(x))).toBe(false);
  await a.page.goto('/#/'); // the session lives in memory only: a hash change, not a reload
  await expect(a.page.getByTestId('home')).toBeVisible(); // or Settings never remounts and keeps the old device list
  await a.page.goto('/#/settings');
  await expect(a.page.getByTestId('device')).toHaveCount(2);
  await expect(a.page.getByTestId('link-new')).toHaveCount(0); // 2 devices: no more links
});

test('a group of 5 with A on both devices; a removed member can not read new messages', async ({ browser, request }) => {
  [b, c, d, e] = [await person(browser, request), await person(browser, request), await person(browser, request), await person(browser, request)];
  await a.page.goto('/#/');
  await a.page.getByTestId('new-group').click();
  await a.page.getByTestId('group-name').fill('Five');
  for (const p of [b, c, d, e]) await a.page.getByTestId(`pick-${p.u.handle}`).check();
  await a.page.getByTestId('group-create').click();
  await expect(a.page.getByTestId('chat-handle')).toHaveText('Five');

  for (const p of [laptop, b.page, c.page, d.page, e.page]) {
    await expect(p.getByTestId('chat-Five')).toBeVisible(SLOW);
    await p.getByTestId('chat-Five').click();
  }
  await laptop.getByTestId('msg-input').fill('from the laptop');
  await laptop.getByTestId('msg-send').click();
  for (const p of [a.page, b.page, c.page, d.page, e.page]) await expect(p.getByTestId('msg-text').last()).toHaveText('from the laptop', SLOW);

  await a.page.getByTestId('chat-members').click();
  await a.page.getByTestId(`remove-${e.u.handle}`).click();
  await expect(a.page.getByTestId(`member-${e.u.handle}`)).toHaveCount(0, SLOW);
  await b.page.getByTestId('msg-input').fill('after E left');
  await b.page.getByTestId('msg-send').click();
  for (const p of [a.page, laptop, c.page, d.page]) await expect(p.getByTestId('msg-text').last()).toHaveText('after E left', SLOW);
  await e.page.waitForTimeout(12_000);
  await expect(e.page.getByText('after E left')).toHaveCount(0);
});
