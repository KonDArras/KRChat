// Small shared UI pieces. Mobile-first: full-width controls, touch targets at least 44 px (min-h-11).
import { useCallback, useState, useSyncExternalStore, type InputHTMLAttributes, type ReactNode } from 'react';
import { t, tOr, type Key } from '../i18n/t.ts';
import { ApiError } from '../api/http.ts';
import { session, subscribe } from '../api/session.ts';

export const useSession = () => useSyncExternalStore(subscribe, session);

export function Page({ title, children, testid }: { title: string; children: ReactNode; testid?: string }) {
  return (
    <section data-testid={testid} className="space-y-4">
      <h2 className="text-2xl font-extrabold tracking-tight text-ink">{title}</h2>
      {children}
    </section>
  );
}

const variants = {
  primary: 'border-ink bg-neon font-bold text-black shadow-[3px_3px_0_rgb(var(--ink))]',
  secondary: 'border-ink bg-panel font-semibold text-ink shadow-[3px_3px_0_rgb(var(--ink))]',
  danger: 'border-ink bg-magenta font-bold text-black shadow-[3px_3px_0_rgb(var(--ink))]',
};

export function Button({
  children,
  onClick,
  testid,
  variant = 'primary',
  disabled,
  type = 'button',
}: {
  children: ReactNode;
  onClick?: () => void;
  testid?: string;
  variant?: keyof typeof variants;
  disabled?: boolean;
  type?: 'button' | 'submit';
}) {
  return (
    <button
      type={type}
      data-testid={testid}
      onClick={onClick}
      disabled={disabled}
      className={`min-h-11 w-full rounded-xl border-2 px-4 text-base transition-transform focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray active:translate-x-[2px] active:translate-y-[2px] active:shadow-none disabled:translate-x-0 disabled:translate-y-0 disabled:border-line disabled:bg-chip disabled:text-muted disabled:shadow-none ${variants[variant]}`}
    >
      {children}
    </button>
  );
}

export function Field({ label, testid, ...rest }: { label: string; testid: string } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label className="block space-y-1">
      <span className="text-sm font-semibold text-ink">{label}</span>
      <input
        data-testid={testid}
        className="min-h-11 w-full rounded-xl border-2 border-ink/70 bg-panel px-3 text-base text-ink placeholder:text-muted focus:border-ink focus:outline-none focus:ring-4 focus:ring-spray/60"
        autoComplete="off"
        {...rest}
      />
    </label>
  );
}

export function ErrorText({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return (
    <p role="alert" data-testid="error" className="rounded-xl border-2 border-magenta bg-magenta/10 p-3 text-sm font-medium text-magenta-ink">
      {msg}
    </p>
  );
}

export function Note({ children, testid }: { children: ReactNode; testid?: string }) {
  return (
    <p data-testid={testid} className="text-sm leading-relaxed text-muted">
      {children}
    </p>
  );
}

/** Maps an error (ApiError code, kcore ErrCode string, WebAuthn DOMException) to a localized message. */
export function errMessage(e: unknown, fallback: Key = 'err.generic'): string {
  if (e instanceof ApiError) return tOr(`err.${e.code}`, fallback);
  if (typeof e === 'string') return tOr(`err.${e}`, fallback);
  if (e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError')) return t('err.passkey');
  return t(fallback);
}

/** Runs one async action at a time; exposes busy and the localized error. */
export function useAction(fallback: Key = 'err.generic') {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const run = useCallback(
    async (f: () => Promise<void>, map?: (e: unknown) => string | null) => {
      setBusy(true);
      setErr(null);
      try {
        await f();
      } catch (e) {
        setErr(map?.(e) ?? errMessage(e, fallback));
      } finally {
        setBusy(false);
      }
    },
    [fallback],
  );
  return { busy, err, setErr, run };
}

export const fmtDate = (x: number | string) => new Date(typeof x === 'number' && x < 1e12 ? x * 1000 : x).toLocaleDateString('en-GB');
export const short = (id: string) => id.slice(0, 6);

/** The 24 words from a saved recovery file: the first line of exactly 24 a-z words (the downloaded file ends with one;
 * a hand-made file with just the words works too). Null if there is none. Parsed on the device only. */
export const wordsFromFile = (text: string): string | null =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim().toLowerCase().split(/\s+/))
    .find((w) => w.length === 24 && w.every((x) => /^[a-z]{3,8}$/.test(x)))
    ?.join(' ') ?? null;

/** "Use the saved file" picker. Reads a small text file locally and hands back its words (or null). */
export function WordsFile({ testid, onWords }: { testid: string; onWords: (words: string | null) => void }) {
  return (
    <label className={`flex min-h-11 w-full cursor-pointer items-center justify-center rounded-xl border-2 px-4 text-base ${variants.secondary}`}>
      {t('words.useFile')}
      <input
        type="file"
        accept=".txt,text/plain"
        data-testid={testid}
        className="sr-only"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = '';
          if (!f) return;
          if (f.size > 4096) return onWords(null);
          void f.text().then(wordsFromFile, () => null).then(onWords);
        }}
      />
    </label>
  );
}
