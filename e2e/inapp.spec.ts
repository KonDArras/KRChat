import { expect, test } from '@playwright/test';
import { testInvite } from './helpers.ts';

// Invite links opened inside Messenger and similar apps.
test.use({ userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 8 Build/AP4A; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/Orca-Android;FBAV/485.0.0;]', viewport: { width: 375, height: 700 } });

test('an invite opened in Messenger asks for the real browser and keeps the invite', async ({ page, request }) => {
  const token = await testInvite(request);
  await page.goto(`/#/invite/${token}`);
  await expect(page.getByTestId('inapp')).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`#/invite/${token}$`)); // the app's own "open in browser" needs it
  expect(await page.getByTestId('inapp-open').getAttribute('href')).toContain(`/#/invite/${token}#Intent;scheme=https;`);
  await expect(page.getByTestId('inapp-link')).toContainText(token);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByTestId('inapp-stay').click();
  await expect(page.getByTestId('handle')).toBeVisible();
  await expect(page).toHaveURL(/#\/signup$/);
});
