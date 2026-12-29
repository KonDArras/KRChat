// Encryption engine and offline-support status rows (landing page and Settings).
import { useEffect, useState } from 'react';
import { boot } from '../kcore/client.ts';
import type { BootStatus } from '../kcore/protocol.ts';
import { t, type Key } from '../i18n/t.ts';
import type { SwState } from '../swRegister.ts';

type KcoreState = 'starting' | BootStatus | 'error';

const tone: Record<string, string> = {
  ready: 'border-neon bg-neon/15 text-neon-ink',
  active: 'border-neon bg-neon/15 text-neon-ink',
  restore_failed: 'border-magenta bg-magenta/10 text-magenta-ink',
  error: 'border-magenta bg-magenta/10 text-magenta-ink',
};

function Row({ id, label, state, text }: { id: string; label: string; state: string; text: string }) {
  return (
    <div className="flex items-center justify-between gap-3 py-3">
      <span className="text-sm text-muted">{label}</span>
      <span
        data-testid={id}
        data-state={state}
        className={`rounded-full border-2 px-3 py-0.5 text-sm font-semibold ${tone[state] ?? 'border-line bg-chip text-muted'}`}
      >
        {text}
      </span>
    </div>
  );
}

// Boot and SW status, once per page load.
let kcoreState: KcoreState = 'starting';
let swState: SwState = 'registering';
const statusListeners = new Set<() => void>();
export const setStatus = (k?: KcoreState, s?: SwState) => {
  if (k) kcoreState = k;
  if (s) swState = s;
  statusListeners.forEach((f) => f());
};

export function Status() {
  const [, force] = useState(0);
  useEffect(() => {
    const f = () => force((n) => n + 1);
    statusListeners.add(f);
    boot().then((r) => setStatus(r.status), () => setStatus('error')); // re-read: signup or recovery may have changed it
    return () => void statusListeners.delete(f);
  }, []);
  return (
    <div className="divide-y-2 divide-dashed divide-line">
      <Row id="kcore-status" label={t('kcore.label')} state={kcoreState} text={t(`kcore.${kcoreState}` as Key)} />
      <Row id="sw-status" label={t('sw.label')} state={swState} text={t(`sw.${swState}` as Key)} />
    </div>
  );
}
