import { scriptUrl } from './trustedTypes.ts';

export type SwState = 'unsupported' | 'registering' | 'active' | 'error';

export function registerSw(onState: (s: SwState) => void): void {
  if (!('serviceWorker' in navigator)) return onState('unsupported');
  onState('registering');
  navigator.serviceWorker
    .register(scriptUrl('kc-sw', '/sw.js'), { scope: '/', updateViaCache: 'none' })
    .then(() => navigator.serviceWorker.ready)
    .then(() => onState('active'))
    .catch(() => onState('error'));
}
