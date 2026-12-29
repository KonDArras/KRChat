import { afterEach, describe, expect, it, vi } from 'vitest';

const boot = vi.fn(async () => ({ status: 'ready', acc: 'A'.repeat(22), dev: 'D'.repeat(22) }));
const wipe = vi.fn();
vi.mock('../kcore/client.ts', () => ({ signSession: async () => 'S'.repeat(86), boot: () => boot(), wipe }));

const A = 'A'.repeat(22);
const T1 = 'eyJ2IjoxfQ.' + 'a'.repeat(43);
const T2 = 'eyJ2IjoyfQ.' + 'b'.repeat(43);
const exp = () => Math.floor(Date.now() / 1000) + 900;
const sess = (token: string) => ({ token, exp: exp(), acc: A, dev: A });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
  boot.mockClear();
  wipe.mockClear();
});

// Every place a token could be persisted in a browser, recorded.
function stubStorage() {
  const writes: string[] = [];
  const storage = () => ({
    setItem: (k: string, v: string) => writes.push(`${k}=${v}`),
    getItem: () => null,
    removeItem: () => {},
    clear: () => {},
    key: () => null,
    length: 0,
  });
  vi.stubGlobal('localStorage', storage());
  vi.stubGlobal('sessionStorage', storage());
  vi.stubGlobal('indexedDB', { open: (n: string) => (writes.push(`idb:${n}`), {}) });
  vi.stubGlobal('caches', { open: async (n: string) => (writes.push(`cache:${n}`), {}) });
  vi.stubGlobal('document', {
    visibilityState: 'visible',
    addEventListener: () => {},
    set cookie(v: string) {
      writes.push(`cookie:${v}`);
    },
    get cookie() {
      return '';
    },
  });
  return writes;
}

/** A fake server: begin gives a challenge, finish gives `next`. Records url + session header + body. */
function server(next: () => Response | Promise<Response>, seen: string[] = []) {
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const h = init.headers as Record<string, string>;
    seen.push(`${url} ${h['X-KC-Session'] ?? '-'} ${init.body}`);
    if (url.endsWith('/begin')) return new Response(JSON.stringify({ challenge: 'N'.repeat(43) }), { status: 200 });
    return next();
  });
  return seen;
}
const ok = (t: string) => () => new Response(JSON.stringify(sess(t)), { status: 200 });
const status = (n: number) => () => new Response(JSON.stringify({ code: 'x' }), { status: n });

describe('session token (memory only; resume by device key)', () => {
  it('resume posts begin then finish with no session header and writes nothing to storage', async () => {
    const writes = stubStorage();
    const seen = server(ok(T2));
    const s = await import('./session.ts');
    expect(await s.resume()).toBe('ok');
    expect(s.token()).toBe(T2);
    expect(seen).toEqual([
      `/api/auth/resume/begin - ${JSON.stringify({ acc: A.slice(0, 22), dev: 'D'.repeat(22) })}`,
      `/api/auth/resume/finish - ${JSON.stringify({ challenge: 'N'.repeat(43), sig: 'S'.repeat(86) })}`,
    ]);
    s.clear();
    expect(s.token()).toBeUndefined();
    expect(writes).toEqual([]);
  });

  it('concurrent resumes share one run; no account on this device is "none" and sends nothing', async () => {
    stubStorage();
    const seen = server(ok(T2));
    const s = await import('./session.ts');
    await Promise.all([s.resume(), s.resume()]);
    expect(seen).toHaveLength(2);
    boot.mockResolvedValueOnce({ status: 'no_account' } as never);
    expect(await s.resume()).toBe('none');
    expect(seen).toHaveLength(2);
    s.clear();
  });

  it('401 -> "login" with no wipe; network error and 429 -> "offline" and the token is kept (I3)', async () => {
    stubStorage();
    server(status(401));
    const s = await import('./session.ts');
    s.setSession(sess(T1));
    expect(await s.resume()).toBe('login');
    expect(s.token()).toBe(T1);
    server(status(429));
    expect(await s.resume()).toBe('offline');
    vi.stubGlobal('fetch', async () => Promise.reject(new TypeError('down')));
    expect(await s.resume()).toBe('offline');
    expect(s.token()).toBe(T1);
    expect(wipe).not.toHaveBeenCalled();
    s.clear();
  });

  it('tick resumes on expiry and after 12 minutes visible; offline keeps state, login loses it', async () => {
    stubStorage();
    vi.useFakeTimers();
    try {
      const seen = server(ok(T2));
      const s = await import('./session.ts');
      const lost = vi.fn();
      s.onSessionLost(lost);
      s.setSession(sess(T1));
      await s.tick();
      expect(seen).toEqual([]);
      vi.setSystemTime(Date.now() + 12 * 60_000);
      await s.tick();
      expect(seen).toHaveLength(2);
      expect(s.token()).toBe(T2);
      // expired + server unreachable: state kept
      vi.setSystemTime(Date.now() + 16 * 60_000);
      server(status(503));
      await s.tick();
      expect(s.token()).toBe(T2);
      expect(lost).not.toHaveBeenCalled();
      // expired + server says 401: lost
      server(status(401));
      await s.tick();
      expect(s.token()).toBeUndefined();
      expect(lost).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('signed-out flag: resume is "none" with no boot or fetch; setSession clears it', async () => {
    stubStorage();
    const kv = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => kv.get(k) ?? null,
      setItem: (k: string, v: string) => void kv.set(k, v),
      removeItem: (k: string) => void kv.delete(k),
    });
    const seen = server(ok(T2));
    const s = await import('./session.ts');
    s.markSignedOut();
    expect(await s.resume()).toBe('none');
    expect(boot).not.toHaveBeenCalled();
    expect(seen).toEqual([]);
    s.setSession(sess(T1));
    expect(kv.has('kc-signed-out')).toBe(false);
    expect(await s.resume()).toBe('ok');
    s.clear();
  });

  it('blocked storage (throws) never breaks resume, log out or setSession', async () => {
    stubStorage();
    const no = () => {
      throw new DOMException('blocked', 'SecurityError');
    };
    vi.stubGlobal('localStorage', { getItem: no, setItem: no, removeItem: no });
    server(ok(T2));
    const s = await import('./session.ts');
    expect(() => s.markSignedOut()).not.toThrow();
    expect(await s.resume()).toBe('ok');
    s.setSession(sess(T1));
    expect(s.token()).toBe(T1);
    s.clear();
  });

  it('clear() during an in-flight resume leaves no session', async () => {
    stubStorage();
    server(ok(T2));
    const s = await import('./session.ts');
    const p = s.resume();
    s.clear();
    expect(await p).toBe('none');
    expect(s.token()).toBeUndefined();
  });

  it('a boot() failure is "none", not "offline"', async () => {
    stubStorage();
    const seen = server(ok(T2));
    const s = await import('./session.ts');
    boot.mockRejectedValueOnce(new Error('worker'));
    expect(await s.resume()).toBe('none');
    expect(seen).toEqual([]);
  });

  it('a session 401 resumes once before the session is lost', async () => {
    stubStorage();
    const seen = server(ok(T2));
    const s = await import('./session.ts');
    const http = await import('./http.ts');
    const lost = vi.fn();
    s.onSessionLost(lost);
    s.setSession(sess(T1));
    const fetch0 = globalThis.fetch;
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) =>
      url === '/api/x' ? new Response('{"code":"unauthorized"}', { status: 401 }) : fetch0(url, init),
    );
    await expect(http.post('/api/x', {}, (await import('zod')).z.unknown(), T1)).rejects.toMatchObject({ status: 401 });
    await vi.waitFor(() => expect(s.token()).toBe(T2));
    expect(seen).toHaveLength(2);
    expect(lost).not.toHaveBeenCalled();
    // and when resume says 401 too, the session is lost
    server(status(401));
    await expect(http.post('/api/x', {}, (await import('zod')).z.unknown(), T2)).rejects.toMatchObject({ status: 401 });
    await vi.waitFor(() => expect(lost).toHaveBeenCalledTimes(1));
    expect(s.token()).toBeUndefined();
  });
});
