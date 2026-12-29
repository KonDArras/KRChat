// Web Push subscription. The push itself is empty; the service worker shows fixed text (I9). The endpoint goes
// to the server only (account/push/subscribe), never to logs or storage here.
import type { z } from 'zod';
import { post } from '../api/http.ts';
import { token } from '../api/session.ts';
import { fromB64, toB64 } from '../b64.ts';
import { MeRes, OkRes } from '../../../shared/auth.ts';

export type PushState = 'unsupported' | 'denied' | 'off' | 'on';

export const pushSupported = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;

export async function pushState(me: z.infer<typeof MeRes>): Promise<PushState> {
  if (!pushSupported()) return 'unsupported';
  if (Notification.permission === 'denied') return 'denied';
  if (Notification.permission !== 'granted' || !me.push) return 'off';
  const reg = await navigator.serviceWorker.getRegistration('/');
  return (await reg?.pushManager.getSubscription()) ? 'on' : 'off';
}

/** Subscribes this device (asking for permission if `ask`, which must come from a tap on iPhone) and tells the server. */
export async function enablePush(vapid: string, ask: boolean): Promise<boolean> {
  if (!pushSupported()) return false;
  if (Notification.permission !== 'granted' && (!ask || (await Notification.requestPermission()) !== 'granted')) return false;
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  const key = sub?.options.applicationServerKey;
  if (sub && (!key || toB64(key) !== vapid)) {
    await sub.unsubscribe(); // made with another VAPID key: it would never deliver
    sub = null;
  }
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64(vapid) });
  const keyOf = (k: PushEncryptionKeyName) => {
    const b = sub!.getKey(k);
    return b ? { [k]: toB64(b) } : {};
  };
  // The keys let the server encrypt the "Incoming call" push; every other push stays empty.
  await post('/api/account/push/subscribe', { endpoint: sub.endpoint, ...keyOf('p256dh'), ...keyOf('auth') }, OkRes, token());
  return true;
}

export async function disablePush(): Promise<void> {
  const reg = pushSupported() ? await navigator.serviceWorker.getRegistration('/') : undefined;
  await (await reg?.pushManager.getSubscription())?.unsubscribe();
  if (token()) await post('/api/account/push/unsubscribe', {}, OkRes, token());
}
