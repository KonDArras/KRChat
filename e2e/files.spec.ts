import { crc32, deflateSync } from 'node:zlib';
import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, FAKE, randomUser, signup, testInvite, openChat } from './helpers.ts';

// Step 8: attachments and link previews between two people, real kcore, the real handlers on the fake backend
// (its /__blob PUT checks what S3 would). Two signups plus poll cycles: serial, with a long timeout.
test.describe.configure({ mode: 'serial', timeout: 120_000 });

/** A w×h solid PNG, so the sender's re-encoding to JPEG has something real to decode. */
function png(w: number, h: number): Buffer {
  const chunk = (type: string, data: Buffer) => {
    const td = Buffer.concat([Buffer.from(type), data]);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr.set([8, 2, 0, 0, 0], 8); // 8-bit RGB
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(w * 3, 0x60)]);
  const idat = deflateSync(Buffer.concat(Array.from({ length: h }, () => row)));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]);
}

type P = { page: Page; u: Awaited<ReturnType<typeof signup>>; bodies: string[] };
async function person(browser: Browser, request: Parameters<typeof signup>[1]): Promise<P> {
  const page = await (await browser.newContext()).newPage();
  await page.addInitScript(() => {
    (window as unknown as { __v: string[] }).__v = [];
    document.addEventListener('securitypolicyviolation', (e) => (window as unknown as { __v: string[] }).__v.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  await addAuthenticator(page);
  const bodies: string[] = [];
  page.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  const u = await signup(page, request, await testInvite(request), randomUser());
  return { page, u, bodies };
}
const violations = (p: P) => p.page.evaluate(() => (window as unknown as { __v: string[] }).__v);

let a: P;
let b: P;
test.afterAll(async () => {
  await a?.page.context().close();
  await b?.page.context().close();
});

test('a photo is re-encoded, sealed and shown inline on both sides; its name never reaches the server', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request);
  await openChat(a.page, b.u.handle);
  await a.page.getByTestId('file-input').setInputFiles({ name: 'secret-holiday.png', mimeType: 'image/png', buffer: png(40, 30) });
  await expect(a.page.getByTestId('file-picked')).toContainText('secret-holiday.jpg');
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg')).toHaveAttribute('data-st', 'sent');
  await expect(a.page.getByTestId('msg-img')).toBeVisible();

  await b.page.getByTestId(`chat-${a.u.handle}`).click({ timeout: 20_000 });
  const img = b.page.getByTestId('msg-img');
  await expect(img).toBeVisible();
  expect(await img.evaluate((e: HTMLImageElement) => [e.naturalWidth, e.naturalHeight, e.src.startsWith('blob:')])).toEqual([40, 30, true]);
  expect([...a.bodies, ...b.bodies].some((x) => x.includes('secret-holiday'))).toBe(false);
  await b.page.getByTestId('request-accept').click(); // more than one message needs an accepted request
  await expect(a.page.getByTestId('request-waiting')).toHaveCount(0, { timeout: 45_000 });
});

test('a non-image labelled as a photo is a download, never rendered', async () => {
  const html = Buffer.from('<html><script>window.__x=1</script></html>');
  await a.page.getByTestId('file-input').setInputFiles({ name: 'evil.jpg', mimeType: 'image/jpeg', buffer: html });
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg')).toHaveCount(2);
  await expect(b.page.getByTestId('msg')).toHaveCount(2, { timeout: 20_000 });
  const file = b.page.getByTestId('msg-file');
  await expect(file).toContainText('evil.jpg');
  await expect(b.page.getByTestId('msg-img')).toHaveCount(1);
  const [dl] = await Promise.all([b.page.waitForEvent('download'), file.click()]);
  expect(dl.suggestedFilename()).toBe('evil.jpg');
  expect(await b.page.evaluate(() => (window as unknown as { __x?: number }).__x)).toBeUndefined();
});

test('a link preview: fragment stripped before unfurl, image re-encoded, receiver never fetches, open asks first', async ({ request }) => {
  // Only this project's link: both projects share one fake backend and run at the same time.
  const story = `https://example.com/story-${test.info().project.name}`;
  await a.page.getByTestId('msg-input').fill(`look ${story}#key=abc`);
  await expect(a.page.getByTestId('prev-draft')).toContainText('Example article');
  const asked = ((await (await request.get(`${FAKE}/__test/unfurls`)).json()) as string[]).filter((u) => u.startsWith(story));
  expect(asked).toEqual([story]);
  await a.page.getByTestId('msg-send').click();
  await expect(a.page.getByTestId('msg')).toHaveCount(3);

  const unfurlCalls: string[] = [];
  b.page.on('request', (r) => (r.url().includes('/unfurl') || r.url().includes('example.com')) && unfurlCalls.push(r.url()));
  await expect(b.page.getByTestId('msg-prev')).toContainText('Example article', { timeout: 20_000 });
  await expect(b.page.getByTestId('prev-img')).toBeVisible();
  expect(unfurlCalls).toEqual([]);
  let shown = '';
  b.page.once('dialog', (d) => ((shown = d.message()), d.dismiss()));
  await b.page.getByTestId('prev-open').click();
  await expect.poll(() => shown).toContain('example.com');
  expect(b.page.context().pages()).toHaveLength(1);
  // The link is in the message only: no API body carries it except A's one unfurl request.
  expect(b.bodies.some((x) => x.includes('example.com'))).toBe(false);
  expect(a.bodies.filter((x) => x.includes('example.com'))).toHaveLength(1);
});

test('a link with a query string is previewed only after a tap', async ({ request }) => {
  // Counts only this project's link: both projects share one fake backend and run their preview tests at the same time.
  const link = `https://example.com/r?token=${test.info().project.name}`;
  const mine = async () => ((await (await request.get(`${FAKE}/__test/unfurls`)).json()) as string[]).filter((u) => u.includes(`token=${test.info().project.name}`)).length;
  const before = await mine();
  await a.page.getByTestId('msg-input').fill(`reset ${link}`);
  await expect(a.page.getByTestId('prev-add')).toBeVisible();
  await a.page.waitForTimeout(1200);
  expect(await mine()).toBe(before);
  await a.page.getByTestId('prev-add').click();
  await expect(a.page.getByTestId('prev-draft')).toBeVisible();
  await a.page.getByTestId('prev-remove').click();
  await expect(a.page.getByTestId('prev-draft')).toHaveCount(0);
  expect(await violations(a)).toEqual([]);
  expect(await violations(b)).toEqual([]);
});

test('a YouTube link plays in the chat, and YouTube hears nothing before the tap', async () => {
  const asked: string[] = [];
  await b.page.context().route(/youtube/, (r) => (asked.push(r.request().url()), r.fulfill({ contentType: 'text/html', body: '<p>player</p>' })));
  await a.page.getByTestId('msg-input').fill('watch https://youtu.be/dQw4w9WgXcQ');
  await a.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId('embed-play')).toBeVisible({ timeout: 20_000 });
  expect(asked).toEqual([]);
  await b.page.getByTestId('embed-play').click();
  await expect(b.page.frameLocator('[data-testid=embed]').getByText('player')).toBeVisible();
  expect(asked).toEqual(['https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=1&playsinline=1&rel=0']);
  const sandbox = await b.page.getByTestId('embed').getAttribute('sandbox');
  expect(sandbox).not.toMatch(/top-navigation|popups|forms/);
  await b.page.getByTestId('embed-close').click();
  await expect(b.page.getByTestId('embed')).toHaveCount(0);
  expect(await violations(b)).toEqual([]);
});
