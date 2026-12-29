// Install offer: which device this is, whether the app is already installed, the browser's install prompt
// (Chrome on Android and desktop) and the one-time banner's dismissal (a UI flag in localStorage, not a secret).
export type Platform = 'ios' | 'android' | 'desktop';

type PromptEvent = Event & { prompt: () => Promise<void>; userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }> };

const DISMISSED = 'kc.installDismissed';
const WORDS_SEEN = 'kc.iosWordsSeen';
let deferred: PromptEvent | null = null;
const listeners = new Set<() => void>();
const notify = () => listeners.forEach((f) => f());

export const platform = (): Platform => {
  const ua = navigator.userAgent;
  // iPadOS reports itself as a Mac; a touch screen gives it away.
  if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
  return /Android/.test(ua) ? 'android' : 'desktop';
};

export const installed = () =>
  matchMedia('(display-mode: standalone)').matches || (navigator as Navigator & { standalone?: boolean }).standalone === true;

/** Called once at startup: the browser fires beforeinstallprompt early, before any screen is shown. */
export function initInstall() {
  addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault(); // we show our own button instead of the browser's mini-infobar
    deferred = e as PromptEvent;
    notify();
  });
  addEventListener('appinstalled', () => {
    deferred = null;
    notify();
  });
}

export const canPrompt = () => deferred !== null;

export async function promptInstall() {
  const e = deferred;
  if (!e) return;
  deferred = null; // a prompt event can be used only once
  await e.prompt();
  await e.userChoice;
  notify();
}

export const bannerDismissed = () => localStorage.getItem(DISMISSED) === '1';
export function dismissBanner() {
  localStorage.setItem(DISMISSED, '1');
  notify();
}

/** iPhone and iPad, still in the browser: the home-screen app starts empty, so warn once that it asks for the 24 words. */
export const iosWordsDue = () => platform() === 'ios' && !installed() && localStorage.getItem(WORDS_SEEN) !== '1';
export function dismissIosWords() {
  localStorage.setItem(WORDS_SEEN, '1');
  notify();
}

/** One counter for every change above, for useSyncExternalStore. */
let version = 0;
listeners.add(() => version++);
export const installVersion = () => version;
export const onInstall = (f: () => void) => (listeners.add(f), () => void listeners.delete(f));
