import { existsSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import { addAuthenticator, signup, testInvite } from './helpers.ts';

// A one-time install banner after login, and the guide in Settings.
test('install banner shows once after login and stays dismissed', async ({ page, request }) => {
  await addAuthenticator(page);
  await signup(page, request, await testInvite(request));
  const banner = page.getByTestId('install-banner');
  await expect(banner).toBeVisible();
  await expect(page.getByTestId('ios-words')).toHaveCount(0); // iPhone and iPad only
  await page.getByTestId('install-dismiss').click();
  await expect(banner).toHaveCount(0);
  await page.reload();
  await expect(page.getByTestId('landing').or(page.getByTestId('home'))).toBeVisible();
  await expect(banner).toHaveCount(0);
});

test('on Android the banner offers the APK, which the site serves', async ({ browser, request }) => {
  test.skip(!existsSync('frontend/public/download/karachat.apk'), 'no APK yet: scripts/build-apk.sh builds it');
  const ctx = await browser.newContext({
    userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  });
  const page = await ctx.newPage();
  await addAuthenticator(page);
  await signup(page, request, await testInvite(request));
  const link = page.getByTestId('install-banner').getByTestId('install-apk');
  await expect(link).toHaveAttribute('href', '/download/karachat.apk');
  const res = await page.request.get(new URL('/download/karachat.apk', page.url()).href);
  expect(res.status()).toBe(200);
  expect((await res.body()).subarray(0, 2).toString()).toBe('PK'); // a zip, i.e. a real APK
  await ctx.close();
});

test('on an iPhone the banner shows the Add to Home Screen steps', async ({ browser, request }) => {
  const ctx = await browser.newContext({
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
  });
  const page = await ctx.newPage();
  await addAuthenticator(page);
  await signup(page, request, await testInvite(request));
  // First a one-time pop-up: the home-screen app will ask for the 24 words again.
  const notice = page.getByTestId('ios-words');
  await expect(notice).toContainText(/24 words/);
  await page.getByTestId('ios-words-ok').click();
  await expect(notice).toHaveCount(0);
  await expect(page.getByTestId('install-banner').getByTestId('install-ios')).toContainText(/Add to Home Screen/);
  await page.reload();
  await expect(page.getByTestId('install-banner')).toBeVisible();
  await expect(notice).toHaveCount(0);
  await page.getByTestId('go-settings').click();
  await expect(page.getByTestId('install-guide').getByTestId('install-ios')).toBeVisible();
  await ctx.close();
});

test('the logged-out home page has the APK button, except on an iPhone', async ({ browser, page }) => {
  await page.goto('/');
  await expect(page.getByTestId('landing').getByTestId('landing-apk')).toHaveAttribute('href', '/download/karachat.apk');
  const ctx = await browser.newContext({
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
  });
  const ios = await ctx.newPage();
  await ios.goto(page.url());
  await expect(ios.getByTestId('landing')).toBeVisible();
  await expect(ios.getByTestId('landing-apk')).toHaveCount(0);
  await ctx.close();
});
