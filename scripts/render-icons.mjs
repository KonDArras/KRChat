// Renders frontend/icon.svg to the PWA icons with Playwright's Chromium (already a dev dependency).
// Run in WSL from the repo root: node scripts/render-icons.mjs
// icon-192/512: rounded corners, transparent outside. icon-maskable: square, for Android masks and
// iPhone's apple-touch-icon (both round it themselves; iOS would paint transparent corners black).
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const rounded = readFileSync('frontend/icon.svg', 'utf8');
const square = rounded.replaceAll('rx="112"', 'rx="0"');
const out = [
  ['icon-192.png', 192, rounded],
  ['icon-512.png', 512, rounded],
  ['icon-maskable-512.png', 512, square],
];

const browser = await chromium.launch();
for (const [name, size, svg] of out) {
  const page = await browser.newPage({ viewport: { width: size, height: size } });
  await page.setContent(`<body style="margin:0">${svg.replace('<svg ', `<svg width="${size}" height="${size}" `)}</body>`);
  await page.screenshot({ path: `frontend/public/${name}`, omitBackground: true });
  await page.close();
}
await browser.close();
