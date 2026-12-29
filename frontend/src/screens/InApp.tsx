// Shown instead of the app inside Messenger, Instagram and the like: open the same page in the real browser.
import { useState } from 'react';
import { outsideLink } from '../inapp.ts';
import { platform } from '../install.ts';
import { t } from '../i18n/t.ts';
import { Button, Note, Page } from './ui.tsx';

export function InAppNotice({ onStay }: { onStay: () => void }) {
  const [copied, setCopied] = useState(false);
  const url = location.href; // still holds the invite: this page never strips it, so the app's own "open in browser" works too
  const out = outsideLink(url);
  return (
    <Page title={t('inapp.title')} testid="inapp">
      <div className="space-y-4">
        <Note>{t('inapp.why')}</Note>
        {out && (
          <a
            href={out}
            data-testid="inapp-open"
            className="flex min-h-11 w-full items-center justify-center rounded-xl border-2 border-ink bg-neon px-4 text-base font-bold text-black shadow-[3px_3px_0_rgb(var(--ink))] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray"
          >
            {t('inapp.open')}
          </a>
        )}
        <Note>{t(platform() === 'ios' ? 'inapp.ios' : 'inapp.android')}</Note>
        <Button variant="secondary" testid="inapp-copy" onClick={() => void navigator.clipboard?.writeText(url).then(() => setCopied(true), () => {})}>
          {t(copied ? 'invites.copied' : 'invites.copy')}
        </Button>
        {/* Some of these browsers refuse the copy button: the link can always be held and copied by hand. */}
        <p data-testid="inapp-link" className="select-all break-all rounded-xl border-2 border-line bg-chip p-3 text-sm">
          {url}
        </p>
        <button data-testid="inapp-stay" onClick={onStay} className="min-h-11 w-full text-sm font-semibold underline">
          {t('inapp.stay')}
        </button>
      </div>
    </Page>
  );
}
