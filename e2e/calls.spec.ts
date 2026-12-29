import { expect, test, type Browser, type Page } from '@playwright/test';
import { addAuthenticator, randomUser, signup, testInvite, openChat } from './helpers.ts';

// Step 9: a 1:1 call between two browsers with fake media, signaled inside MLS through the mailbox.
// Without the WebSocket each step waits for a 10 s poll, so the call takes a while to set up.
test.describe.configure({ mode: 'serial', timeout: 180_000 });
test.use({
  launchOptions: { args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] },
  permissions: ['microphone', 'camera'],
});

async function person(browser: Browser, request: Parameters<typeof signup>[1]) {
  const page = await (await browser.newContext({ permissions: ['microphone', 'camera'] })).newPage();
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
const tracks = (p: Page) =>
  p.getByTestId('call-remote').first().evaluate((v) => ((v as HTMLVideoElement).srcObject as MediaStream | null)?.getAudioTracks().length ?? 0);

test('A calls B: B rings, answers, both hear each other; no SDP or fingerprint reaches the server in clear; A hangs up', async ({ browser, request }) => {
  a = await person(browser, request);
  b = await person(browser, request);
  await openChat(a.page, b.u.handle);
  await a.page.getByTestId('msg-input').fill('call?');
  await a.page.getByTestId('msg-send').click();
  await expect(b.page.getByTestId(`chat-${a.u.handle}`)).toBeVisible({ timeout: 20_000 });
  await b.page.getByTestId(`accept-${a.u.handle}`).click(); // calls need an accepted request
  await expect(b.page.getByTestId('requests')).toHaveCount(0);

  const bodies: string[] = [];
  for (const p of [a.page, b.page]) p.on('request', (r) => r.url().includes('/api/') && bodies.push(r.postData() ?? ''));
  await a.page.getByTestId('call-audio').click();
  await expect(a.page.getByTestId('call')).toHaveAttribute('data-phase', 'calling');
  await expect(b.page.getByTestId('call')).toHaveAttribute('data-phase', 'incoming', { timeout: 20_000 });
  await expect(b.page.getByTestId('call-name')).toHaveText(`@${a.u.handle}`);
  await b.page.getByTestId('call-answer').click();
  await expect(a.page.getByTestId('call')).toHaveAttribute('data-phase', 'in', { timeout: 20_000 });
  // Connected, fingerprints checked (a mismatch hangs up), media flowing both ways.
  for (const p of [a.page, b.page]) {
    await expect(p.getByTestId('call-remote')).toHaveCount(1, { timeout: 60_000 });
    await expect.poll(() => tracks(p), { timeout: 30_000 }).toBe(1);
  }
  await b.page.waitForTimeout(3000); // the fingerprint check runs once connected: still in the call afterwards
  await expect(b.page.getByTestId('call')).toHaveAttribute('data-phase', 'in');
  expect(bodies.some((x) => /fingerprint|a=candidate|v=0/.test(x))).toBe(false);
  // Calls never enter history: still just the one message.
  await expect(a.page.getByTestId('msg')).toHaveCount(1);

  await a.page.getByTestId('call-hangup').click();
  await expect(a.page.getByTestId('call')).toHaveAttribute('data-phase', 'ended');
  await expect(b.page.getByTestId('call')).toHaveAttribute('data-phase', 'ended', { timeout: 20_000 });
  await expect(b.page.getByTestId('call')).toHaveCount(0, { timeout: 10_000 });
});

test('B declines: A sees "declined"', async () => {
  await b.page.getByTestId(`chat-${a.u.handle}`).click();
  await b.page.getByTestId('call-video').click();
  await expect(a.page.getByTestId('call')).toHaveAttribute('data-phase', 'incoming', { timeout: 20_000 });
  await a.page.getByTestId('call-hangup').click();
  await expect(b.page.getByTestId('call-why')).toHaveText(/declined/, { timeout: 20_000 });
});
