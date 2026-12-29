// Session token: in memory only: never in storage, URLs or logs. A launch, an expired token, the 12-minute
// renewal (page visible) and a session 401 all resume by signing a server challenge with this device's key (no
// passkey prompt). Only a 401 from the server means "log in again"; any other failure keeps the state and retries (I3: no wipe).
import { ChallengeRes, OptionsRes, Session } from '../../../shared/auth.ts';
import type { z } from 'zod';
import { ApiError, post, setUnauthorizedHandler } from './http.ts';
import { boot, signSession } from '../kcore/client.ts';
import { authenticate } from '../auth/webauthn.ts';

export type SessionT = z.infer<typeof Session>;

const REFRESH_MS = 12 * 60_000;
let current: SessionT | null = null;
let refreshedAt = 0;
let timer: ReturnType<typeof setInterval> | null = null;
let onLogout: () => void = () => {};
const listeners = new Set<() => void>();

export const token = (): string | undefined => current?.token;
export const session = (): SessionT | null => current;
export const subscribe = (f: () => void) => {
  listeners.add(f);
  return () => void listeners.delete(f);
};
const notify = () => listeners.forEach((f) => f());

/** Called once by the app: where to go when the session is gone. */
export function onSessionLost(f: () => void) {
  onLogout = f;
  // A session 401 restores the session by resume (the failed request is not retried; the next action works). No loop:
  // resume's posts carry no token, so http.ts never fires this for them.
  setUnauthorizedHandler(() => void resume().then((r) => (r === 'login' || r === 'none') && lose()));
}

let lost = false;
/** True when the session ended by a 401 or expiry (go to login), false after an intentional clear() or a new session. */
export const wasLost = () => lost;

function lose() {
  if (!current) return; // concurrent 401s each resume and lose: only the first counts, or `lost` is reset under the redirect
  clear();
  lost = true;
  onLogout();
}

// Non-secret flag (no key material): an intentional log out stays logged out across reloads, until a session is set.
// Storage can be blocked (some private modes): then the flag is a no-op and a log out lasts until the next reload.
const SIGNED_OUT = 'kc-signed-out';
const flag = (f: () => unknown) => {
  try {
    return f();
  } catch {
    return undefined;
  }
};
export const markSignedOut = () => void flag(() => localStorage.setItem(SIGNED_OUT, '1'));
const isSignedOut = () => flag(() => localStorage.getItem(SIGNED_OUT)) === '1';

let generation = 0;
export function clear() {
  generation++; // a resume in flight must not set a session after this
  lost = false;
  current = null;
  if (timer) clearInterval(timer);
  timer = null;
  notify();
}

export function setSession(s: SessionT) {
  flag(() => localStorage.removeItem(SIGNED_OUT));
  lost = false;
  current = s;
  refreshedAt = Date.now();
  if (!timer) timer = setInterval(() => void tick(), 30_000);
  notify();
}

const visible = () => typeof document === 'undefined' || document.visibilityState === 'visible';

export async function tick(): Promise<void> {
  if (!current) return;
  if (Date.now() < current.exp * 1000 && !(visible() && Date.now() - refreshedAt >= REFRESH_MS)) return;
  const r = await resume();
  if (r === 'login' || r === 'none') lose(); // 'offline': keep state, retry on the next tick or visibilitychange
}

type Resumed = 'ok' | 'none' | 'login' | 'offline';
let inflight: Promise<Resumed> | null = null;
/** Open a session from this device's key alone: begin, sign the challenge, finish. Concurrent calls share one run. */
export function resume(): Promise<Resumed> {
  if (isSignedOut()) return Promise.resolve('none'); // before inflight: nothing to share or clear
  return (inflight ??= (async (): Promise<Resumed> => {
    const gen = generation;
    try {
      const b = await boot().catch(() => null); // worker failure: 'none', so a new device can still sign up or recover
      if (!b || b.status !== 'ready' || !b.acc || !b.dev) return 'none';
      const { challenge } = await post('/api/auth/resume/begin', { acc: b.acc, dev: b.dev }, ChallengeRes);
      const sig = await signSession(challenge);
      const s = await post('/api/auth/resume/finish', { challenge, sig }, Session);
      if (gen !== generation) return 'none';
      setSession(s);
      return 'ok';
    } catch (e) {
      return e instanceof ApiError && e.status === 401 ? 'login' : 'offline';
    } finally {
      inflight = null;
    }
  })());
}

if (typeof document !== 'undefined') document.addEventListener('visibilitychange', () => void tick());

/** Fresh passkey assertion for this device: account deletion, device removal, admin actions. */
export async function stepUp() {
  const { options } = await post('/api/account/stepup/begin', {}, OptionsRes, token());
  return authenticate(options);
}
