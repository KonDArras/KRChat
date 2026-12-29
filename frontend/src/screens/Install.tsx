// Install banner (once, after login), the install guide in Settings and the landing page's APK button. Android gets the APK; desktop the
// browser's own install prompt, or the menu steps when the browser doesn't offer one.
import { useSyncExternalStore } from 'react';
import { t } from '../i18n/t.ts';
import { bannerDismissed, canPrompt, dismissBanner, dismissIosWords, installed, installVersion, iosWordsDue, onInstall, platform, promptInstall } from '../install.ts';
import { HOME } from '../hosting.ts';
import { Button, Note } from './ui.tsx';

const useInstall = () => useSyncExternalStore(onInstall, installVersion);

/** The iOS share symbol (a box with an arrow), so the step matches what the user sees in Safari. */
function ShareIcon() {
  return (
    <svg viewBox="0 0 24 24" className="inline h-5 w-5 -translate-y-0.5" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3v12M8 7l4-4 4 4M6 11H5v10h14V11h-1" />
    </svg>
  );
}

function Steps({ items, testid }: { items: React.ReactNode[]; testid: string }) {
  return (
    <ol data-testid={testid} className="space-y-2">
      {items.map((s, i) => (
        <li key={i} className="flex gap-3 text-sm leading-relaxed">
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border-2 border-ink bg-neon text-xs font-bold text-black">{i + 1}</span>
          <span className="pt-0.5">{s}</span>
        </li>
      ))}
    </ol>
  );
}

function IosSteps() {
  return (
    <Steps
      testid="install-ios"
      items={[
        t('install.ios1').replace('{host}', location.host),
        <>
          {t('install.ios2a')} <ShareIcon /> {t('install.ios2b')}
        </>,
        t('install.ios3'),
        t('install.ios4'),
      ]}
    />
  );
}

/** The TWA APK (build-apk.sh), a static file signed by the key in /.well-known/assetlinks.json. */
function ApkButton({ testid = 'install-apk' }: { testid?: string }) {
  return (
    <a
      href="/download/karachat.apk"
      download
      data-testid={testid}
      className="flex min-h-11 w-full items-center justify-center rounded-xl border-2 border-ink bg-neon px-4 text-base font-bold text-black shadow-[3px_3px_0_rgb(var(--ink))] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray"
    >
      {t('install.apk')}
    </a>
  );
}

function AndroidInstall() {
  return (
    <div className="space-y-3">
      <ApkButton />
      <Steps testid="install-android" items={[t('install.apk1'), t('install.apk2')]} />
    </div>
  );
}

/** Landing page: the APK for anyone not on an iPhone and not already in the installed app. */
export function LandingInstall() {
  useInstall();
  return HOME || installed() || platform() === 'ios' ? null : <ApkButton testid="landing-apk" />;
}

function BrowserInstall() {
  useInstall();
  if (platform() === 'android' && !HOME) return <AndroidInstall />;
  if (canPrompt())
    return (
      <Button testid="install-prompt" onClick={() => void promptInstall()}>
        {t('install.button')}
      </Button>
    );
  return <Steps testid="install-menu" items={[t('install.desktop1'), t('install.menu2')]} />;
}

/** Settings: this device's way first; the iPhone steps always, so they can be shown to a friend. */
export function InstallGuide() {
  useInstall();
  const ios = platform() === 'ios';
  return (
    <div className="space-y-4" data-testid="install-guide">
      {installed() ? <Note testid="install-done">{t('install.done')}</Note> : !ios && <BrowserInstall />}
      <div className="space-y-2">
        <h4 className="font-bold">{t('install.iosTitle')}</h4>
        <IosSteps />
      </div>
    </div>
  );
}

/** Home, once: hidden when the app already runs installed or the banner was dismissed. */
export function InstallBanner() {
  useInstall();
  if (installed() || bannerDismissed()) return null;
  const ios = platform() === 'ios';
  return (
    <aside data-testid="install-banner" className="space-y-3 rounded-2xl border-2 border-ink bg-neon/15 p-4">
      <h3 className="text-lg font-extrabold">{t('install.bannerTitle')}</h3>
      <Note>{t(ios ? 'install.bannerIos' : 'install.bannerOther')}</Note>
      {ios ? <IosSteps /> : <BrowserInstall />}
      <Button variant="secondary" testid="install-dismiss" onClick={dismissBanner}>
        {t('install.dismiss')}
      </Button>
    </aside>
  );
}

/** iPhone and iPad, once after login: the home-screen app will ask for the 24 words, so have them ready first. */
export function IosWordsNotice() {
  useInstall();
  if (!iosWordsDue()) return null;
  return (
    <div role="dialog" aria-modal="true" aria-labelledby="ios-words-title" data-testid="ios-words" className="fixed inset-0 z-40 flex items-center justify-center bg-ink/70 p-4">
      <div className="max-h-full w-full max-w-md space-y-3 overflow-y-auto rounded-[22px] border-[3px] border-ink bg-panel p-5 shadow-[7px_7px_0_#ff2bd6]">
        <h2 id="ios-words-title" className="text-2xl font-extrabold">
          {t('iosWords.title')}
        </h2>
        <p className="text-sm leading-relaxed">{t('iosWords.why')}</p>
        <p className="text-sm leading-relaxed">{t('iosWords.once')}</p>
        <Button testid="ios-words-ok" onClick={dismissIosWords}>
          {t('iosWords.ok')}
        </Button>
      </div>
    </div>
  );
}
