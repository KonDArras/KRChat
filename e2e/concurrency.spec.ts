import { expect, test } from '@playwright/test';

// I19 / T2: two tabs, each with its own worker, hammer the same state through navigator.locks.
// Dev project only: it imports the TS module by URL, which a production bundle does not expose.
type C = { checkpoint(): Promise<number>; createAccount(acc: string, dev: string): Promise<unknown> };

test('T2: two pages, 10 concurrent checkpoints each, 20 distinct counters, no stale_state', async ({ browser }, info) => {
  test.skip(info.project.name !== 'dev', 'needs /src/kcore/client.ts');
  const ctx = await browser.newContext();
  const [a, b] = [await ctx.newPage(), await ctx.newPage()];
  for (const p of [a, b]) {
    await p.goto('/');
    await expect(p.getByTestId('kcore-status')).toHaveAttribute('data-state', 'no_account');
  }
  const run = (p: typeof a) =>
    p.evaluate(async () => {
      const u = '/src/kcore/client.ts'; // variable specifier: resolved by the browser, not by TypeScript
      const c: C = await import(/* @vite-ignore */ u);
      const out: (number | string)[] = [];
      await Promise.all(Array.from({ length: 10 }, () => c.checkpoint().then((n) => out.push(n), (e) => out.push(String(e)))));
      return out;
    });
  // checkpoint needs an account: create one with random ids (no server involved).
  const start = await a.evaluate(async () => {
    const u = '/src/kcore/client.ts';
    const c: C = await import(/* @vite-ignore */ u);
    const id = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    await c.createAccount(id(), id());
    return c.checkpoint();
  });
  const [ra, rb] = await Promise.all([run(a), run(b)]);
  const all = [...ra, ...rb];
  expect(all.filter((x) => typeof x === 'string')).toEqual([]);
  expect(new Set(all).size).toBe(20);
  const end = await a.evaluate(async () => {
    const u = '/src/kcore/client.ts';
    const c: C = await import(/* @vite-ignore */ u);
    return c.checkpoint();
  });
  expect(end).toBe(start + 21);
  expect(Math.min(...(all as number[]))).toBe(start + 1);
  await ctx.close();
});
