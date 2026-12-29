// Light / dark mode: follows the system unless the user picks one in Settings. The choice is a UI preference,
// not a secret, so it lives in localStorage on this device only.
export type ThemePref = 'system' | 'light' | 'dark';

const KEY = 'kc.theme';
const media = matchMedia('(prefers-color-scheme: dark)');
const listeners = new Set<() => void>();

export const getTheme = (): ThemePref => {
  const v = localStorage.getItem(KEY);
  return v === 'light' || v === 'dark' ? v : 'system';
};

function apply() {
  const pref = getTheme();
  const dark = pref === 'dark' || (pref === 'system' && media.matches);
  document.documentElement.classList.toggle('dark', dark);
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', dark ? '#1a181d' : '#d8d5cf');
  listeners.forEach((f) => f());
}

export function setTheme(pref: ThemePref) {
  if (pref === 'system') localStorage.removeItem(KEY);
  else localStorage.setItem(KEY, pref);
  apply();
}

export function initTheme() {
  media.addEventListener('change', apply);
  apply();
}

export const onTheme = (f: () => void) => (listeners.add(f), () => void listeners.delete(f));
