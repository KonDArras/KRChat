// The small browsers inside Messenger, Instagram and other apps. They can't save the recovery file, mostly can't
// make passkeys, and keep their own storage, so an account made there is lost once the window closes.
import { installed, platform } from './install.ts';

const APPS = /FBAN|FBAV|FB_IAB|FBIOS|Messenger|Instagram|\bLine\/|TikTok|musical_ly|BytedanceWebview|Snapchat|Twitter|LinkedInApp|Pinterest|\bGSA\//;

export const isInApp = (ua: string, standalone: boolean) =>
  !standalone &&
  (APPS.test(ua) ||
    /Android.*; wv\)/.test(ua) || // any other Android WebView
    (/iPhone|iPad|iPod/.test(ua) && !/Safari\//.test(ua))); // any other iOS one; home-screen apps lack it too, hence `standalone`

export const inApp = () => isInApp(navigator.userAgent, installed());

/** On Android, a link that hands the page to the phone's own browser. iOS has no such link. */
export const outsideLink = (url: string) => {
  if (platform() !== 'android') return null;
  return `intent://${url.replace(/^https?:\/\//, '')}#Intent;scheme=https;action=android.intent.action.VIEW;category=android.intent.category.BROWSABLE;end`;
};
