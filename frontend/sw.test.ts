/* eslint-disable @typescript-eslint/no-explicit-any -- test fakes */
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { describe, expect, it, vi } from 'vitest';

const src = readFileSync(new URL('./public/sw.js', import.meta.url), 'utf8');

function load(windows: any[] = []) {
  const handlers: Record<string, (e: any) => void> = {};
  const showNotification = vi.fn(() => Promise.resolve());
  const openWindow = vi.fn(() => Promise.resolve());
  const self = {
    registration: { showNotification },
    clients: { matchAll: () => Promise.resolve(windows), openWindow, claim: () => Promise.resolve() },
    addEventListener: (n: string, f: (e: any) => void) => (handlers[n] = f),
    skipWaiting: () => Promise.resolve(),
  };
  vm.runInNewContext(src, { self, caches: { match: (u: string) => Promise.resolve('cached:' + u) }, fetch: () => Promise.reject(new Error('offline')) });
  return { handlers, showNotification, openWindow };
}

describe('service worker', () => {
  it('has no part in sessions: no kcore, importScripts or resume route', () => {
    for (const w of ['kcore', 'importScripts', '/api/auth/resume']) expect(src).not.toContain(w);
  });

  it('push ignores the payload and shows fixed text (I9)', async () => {
    const { handlers, showNotification } = load();
    const waits: Promise<unknown>[] = [];
    handlers.push({
      data: { text: () => 'SECRET-PLAINTEXT', json: () => ({ body: 'SECRET-PLAINTEXT' }) },
      waitUntil: (p: Promise<unknown>) => waits.push(p),
    });
    await Promise.all(waits);
    expect(showNotification).toHaveBeenCalledWith('KaraChat', { body: 'New message', tag: 'kc' });
    expect(JSON.stringify(showNotification.mock.calls)).not.toContain('SECRET');
  });

  it('push tells open windows to poll with a fixed string, nothing from the payload (I9, I32)', async () => {
    const postMessage = vi.fn();
    const { handlers } = load([{ postMessage }]);
    const waits: Promise<unknown>[] = [];
    handlers.push({ data: { text: () => 'SECRET-PLAINTEXT' }, waitUntil: (p: Promise<unknown>) => waits.push(p) });
    await Promise.all(waits);
    expect(postMessage.mock.calls).toEqual([['kc-poll']]);
  });

  it('a ring push shows "Incoming call" only for exactly {"t":"call"} (I46); nothing else from the payload', async () => {
    const show = async (text: string) => {
      const { handlers, showNotification } = load();
      handlers.push({ data: { text: () => text }, waitUntil: () => {} });
      return showNotification.mock.calls[0];
    };
    expect(await show('{"t":"call"}')).toEqual(['KaraChat', { body: 'Incoming call', tag: 'kc-call' }]);
    for (const x of ['{"t":"call","from":"Bob"}', '{"t": "call"}', 'Bob is calling'])
      expect(await show(x)).toEqual(['KaraChat', { body: 'New message', tag: 'kc' }]);
  });

  it('notificationclick opens / only', async () => {
    const { handlers, openWindow } = load();
    const close = vi.fn();
    const waits: Promise<unknown>[] = [];
    handlers.notificationclick({ notification: { close, data: { url: 'https://evil.example' } }, waitUntil: (p: Promise<unknown>) => waits.push(p) });
    await Promise.all(waits);
    expect(close).toHaveBeenCalled();
    expect(openWindow).toHaveBeenCalledWith('/');
  });

  it('fetch ignores non-navigations; offline navigation gets the offline page', async () => {
    const { handlers } = load();
    const respondWith = vi.fn();
    handlers.fetch({ request: { mode: 'cors' }, respondWith });
    expect(respondWith).not.toHaveBeenCalled();
    handlers.fetch({ request: { mode: 'navigate' }, respondWith });
    expect(respondWith).toHaveBeenCalledTimes(1);
    expect(await respondWith.mock.calls[0][0]).toBe('cached:/offline.html');
  });
});
