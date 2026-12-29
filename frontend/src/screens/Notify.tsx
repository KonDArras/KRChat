// Notifications on/off. The permission prompt only ever follows a tap (iPhone requires it) and says why first.
import { useCallback, useEffect, useState } from 'react';
import { post } from '../api/http.ts';
import { token } from '../api/session.ts';
import { disablePush, enablePush, pushState, type PushState } from '../chat/push.ts';
import { t } from '../i18n/t.ts';
import { MeRes } from '../../../shared/auth.ts';
import { Button, ErrorText, Note, useAction } from './ui.tsx';

function usePush() {
  const [state, setState] = useState<PushState | null>(null);
  const [vapid, setVapid] = useState('');
  const load = useCallback(async () => {
    const me = await post('/api/account/me', {}, MeRes, token());
    setVapid(me.vapid);
    setState(await pushState(me));
  }, []);
  useEffect(() => void load().catch(() => {}), [load]);
  return { state, vapid, load };
}

/** The Settings section: state, why, and the on/off button. */
export function NotifySettings() {
  const { state, vapid, load } = usePush();
  const { busy, err, run } = useAction();
  if (!state) return null;
  return (
    <div className="space-y-3" data-testid="notify" data-state={state}>
      <Note>{t(`notify.${state}`)}</Note>
      {state === 'off' && (
        <Button testid="notify-on" disabled={busy} onClick={() => run(async () => (await enablePush(vapid, true), await load()))}>
          {t('notify.turnOn')}
        </Button>
      )}
      {state === 'on' && (
        <Button testid="notify-off" variant="secondary" disabled={busy} onClick={() => run(async () => (await disablePush(), await load()))}>
          {t('notify.turnOff')}
        </Button>
      )}
      <ErrorText msg={err} />
    </div>
  );
}

/** A small prompt on the chat list while notifications are off and could be turned on. */
export function NotifyBanner() {
  const { state, vapid, load } = usePush();
  const [hidden, setHidden] = useState(false);
  const { busy, err, run } = useAction();
  if (state !== 'off' || hidden) return null;
  return (
    <div className="space-y-2 rounded-xl border-2 border-line bg-chip p-3" data-testid="notify-banner">
      <p className="text-sm">{t('notify.why')}</p>
      <div className="flex gap-2">
        <Button testid="notify-banner-on" disabled={busy} onClick={() => run(async () => (await enablePush(vapid, true), await load()))}>
          {t('notify.turnOn')}
        </Button>
        <Button variant="secondary" testid="notify-banner-later" onClick={() => setHidden(true)}>
          {t('install.dismiss')}
        </Button>
      </div>
      <ErrorText msg={err} />
    </div>
  );
}
