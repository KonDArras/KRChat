// The call overlay: incoming ring, calling, in a call, "Call is full". Streams render through srcObject only.
import { useEffect, useRef, useState } from 'react';
import * as K from '../kcore/client.ts';
import { answer, hangup, mute, onCallView, startCalls, type CallView } from '../call/call.ts';
import { t, type Key } from '../i18n/t.ts';
import { title } from './Chats.tsx';

function Media({ s, self, video }: { s: MediaStream; self?: boolean; video: boolean }) {
  const r = useRef<HTMLVideoElement>(null);
  useEffect(() => {
    if (r.current) r.current.srcObject = s;
  }, [s]);
  return (
    <video
      ref={r}
      autoPlay
      playsInline
      muted={self}
      data-testid={self ? 'call-self' : 'call-remote'}
      className={video ? (self ? 'absolute bottom-2 right-2 w-1/3 rounded-lg border-2 border-ink' : 'w-full rounded-xl bg-ink') : 'hidden'}
    />
  );
}

const WHY: Record<string, Key> = { missed: 'call.missed', declined: 'call.declined', failed: 'call.failed', security: 'call.security', media: 'call.media', elsewhere: 'call.elsewhere' };
const btn = 'min-h-11 flex-1 rounded-xl border-2 px-3 font-semibold focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray';

export function CallOverlay() {
  const [v, setV] = useState<CallView | null>(null);
  const [name, setName] = useState('');
  useEffect(() => (startCalls(), onCallView(setV)), []);
  const peer = v?.peer;
  useEffect(() => {
    if (!peer) return;
    void K.chats().then((cs) => {
      const c = cs.find((x) => x.peer === peer);
      setName(c ? title(c) : '');
    });
  }, [peer]);
  if (!v) return null;
  const head: Key =
    v.phase === 'incoming' ? (v.video ? 'call.incomingVideo' : 'call.incoming') : v.phase === 'calling' ? 'call.calling' : v.phase === 'full' ? 'call.full' : v.phase === 'ended' ? 'call.ended' : 'call.in';
  return (
    <div role="dialog" aria-modal="true" aria-label={t(head)} data-testid="call" data-phase={v.phase} className="fixed inset-0 z-50 flex items-center justify-center bg-ink/70 p-4">
      <div className="w-full max-w-md space-y-3 rounded-[22px] border-[3px] border-ink bg-panel p-5 shadow-[7px_7px_0_#ff2bd6]">
        <p className="text-sm font-semibold text-muted">{t(head)}</p>
        <h2 className="truncate text-2xl font-extrabold" data-testid="call-name">
          {name}
        </h2>
        {v.phase === 'ended' && v.why && <p data-testid="call-why" className="text-sm">{t(WHY[v.why]!)}</p>}
        {v.phase === 'full' && <p className="text-sm">{t('call.fullNote')}</p>}
        <div className="relative space-y-2">
          {v.remotes.map((r) => r.stream && <Media key={r.dev} s={r.stream} video={v.video} />)}
          {v.local && v.video && <Media s={v.local} self video />}
        </div>
        {v.phase === 'in' && <p className="text-xs text-muted">{t('call.background')}</p>}
        <div className="flex gap-2">
          {v.phase === 'incoming' && (
            <button data-testid="call-answer" onClick={() => void answer().catch(hangup)} className={`${btn} border-ink bg-spray`}>
              {t('call.answer')}
            </button>
          )}
          {v.phase === 'in' && (
            <button data-testid="call-mute" aria-pressed={v.muted} onClick={() => mute(!v.muted)} className={`${btn} border-ink`}>
              {t(v.muted ? 'call.unmute' : 'call.mute')}
            </button>
          )}
          {v.phase !== 'ended' && (
            <button data-testid="call-hangup" onClick={hangup} className={`${btn} border-magenta text-magenta-ink`}>
              {t(v.phase === 'incoming' ? 'call.decline' : v.phase === 'full' ? 'call.close' : 'call.hangup')}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
