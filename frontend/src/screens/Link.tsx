// Second device by 4 words (I37, I37a). The new device shows 4 words and their QR code; the first device scans
// or types them in Settings and approves with its passkey; the new device then makes its own passkey. The words never
// reach the server (only word 1's index, the nameplate): kcore runs SPAKE2 over them and boxes the reply under its key,
// so the server can't swap keys in between.
import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ApiError, post } from '../api/http.ts';
import { setSession, stepUp, token } from '../api/session.ts';
import { register } from '../auth/webauthn.ts';
import { boot, linkApprove, linkFinish, linkLookup, linkStart, reset, signSession } from '../kcore/client.ts';
import { t } from '../i18n/t.ts';
import { LinkGetRes, LinkPollRes, LinkStartRes, OkRes, Session } from '../../../shared/auth.ts';
import { Button, ErrorText, Field, Note, Page, errMessage, useAction } from './ui.tsx';
import { QrCode, QrScanner } from './LinkQr.tsx';

const POLL_MS = 15_000;
const LINK_MS = 10 * 60_000;
type Offer = { code: string; lookup: number; poll: string; at: number };

/** The new device: route /link. */
export function LinkThisDevice() {
  const navigate = useNavigate();
  const [offer, setOffer] = useState<Offer | null>(null);
  const [expired, setExpired] = useState(false);
  const { busy, err, setErr, run } = useAction();

  const start = () =>
    run(async () => {
      setOffer(null); // spent words never show again
      setExpired(false);
      if ((await boot()).status === 'ready') throw new Error('has_account');
      await reset(); // nothing usable here (no account, or keys that failed to open)
      for (let n = 0; ; n++) {
        const { code, ...o } = await linkStart();
        try {
          await post('/api/auth/link/start', o, LinkStartRes);
          setOffer({ code, lookup: o.lookup, poll: o.poll, at: Date.now() });
          return;
        } catch (e) {
          if (!(e instanceof ApiError && e.status === 409) || n > 2) throw e; // the nameplate is in use: new words
        }
      }
    }, (e) => (e instanceof Error && e.message === 'has_account' ? t('link.hasAccount') : null));

  const check = useCallback(
    () =>
      run(async () => {
        if (!offer) return;
        if (Date.now() - offer.at > LINK_MS) return setExpired(true);
        let r;
        try {
          r = await post('/api/auth/link/poll', { lookup: offer.lookup, poll: offer.poll }, LinkPollRes);
        } catch (e) {
          if (e instanceof ApiError && e.status === 404) return setExpired(true);
          throw e;
        }
        if (!r.ready) return;
        // Someone who saw the words could approve them from their own account: the user checks whose it is.
        if (!window.confirm(`${t('link.joinAs')} @${r.options.user.name}?`)) return setExpired(true);
        // One reply per offer: if the box doesn't open (wrong words, or a swap), these words are spent.
        let pub;
        try {
          ({ pub } = await linkFinish({ acc: r.acc, dev: r.dev, identityPk: r.identityPk, msgB: r.msgB, sealed: r.sealed }));
        } catch (e) {
          setExpired(true);
          throw e;
        }
        const credential = await register(r.options);
        const devSig = await signSession(r.options.challenge);
        setSession(await post('/api/auth/link/complete', { lookup: offer.lookup, poll: offer.poll, credential, pub, devSig }, Session));
        setOffer(null);
        navigate('/', { replace: true });
      }, (e) => (e === 'policy' || e === 'decrypt_failed' ? t('link.forged') : null)),
    [offer, run, navigate],
  );

  useEffect(() => {
    if (!offer || expired) return;
    const id = setInterval(() => document.visibilityState === 'visible' && void check(), POLL_MS);
    return () => clearInterval(id);
  }, [offer, expired, check]);

  useEffect(() => () => setErr(null), [setErr]);

  return (
    <Page title={t('link.title')} testid="link">
      {!offer || expired ? (
        <>
          <Note>{expired ? t('link.expired') : t('link.startIntro')}</Note>
          <Button testid="link-start" disabled={busy} onClick={() => void start()}>
            {t(expired ? 'link.again' : 'link.start')}
          </Button>
        </>
      ) : (
        <>
          <Note>{t('link.intro')}</Note>
          <QrCode words={offer.code} />
          <p data-testid="link-code" className="select-all rounded-xl border-2 border-ink bg-panel p-4 text-center text-2xl font-bold">
            {offer.code}
          </p>
          <Note>{t('link.waiting')}</Note>
          <Button testid="link-check" variant="secondary" disabled={busy} onClick={() => void check()}>
            {busy ? t('common.working') : t('link.check')}
          </Button>
        </>
      )}
      <ErrorText msg={err} />
    </Page>
  );
}

/** The first device: a Settings section. Only shown when this device holds the identity key and has room for one more. */
export function LinkNewDevice({ onDone }: { onDone: () => void }) {
  const [code, setCode] = useState('');
  const [done, setDone] = useState(false);
  const [scanning, setScanning] = useState(false);
  const scanned = useCallback((w: string) => (setScanning(false), setCode(w)), []);
  const { busy, err, run } = useAction();

  const approve = () =>
    run(
      async () => {
        setDone(false);
        const lookup = await linkLookup(code);
        const offer = await post('/api/account/link/get', { lookup }, LinkGetRes, token());
        if (!window.confirm(t('link.confirm'))) return;
        // kcore checked the 4 words against the list before the lookup (I37a). Wrong words are found only on the new
        // device, whose box then doesn't open.
        const r = await linkApprove({ code, ...offer });
        const stepup = await stepUp();
        await post('/api/account/link/approve', { lookup, msgB: r.msgB, sealed: r.sealed, stepup }, OkRes, token());
        setCode('');
        setDone(true);
        onDone();
      },
      (e) =>
        e === 'bad_code' || e === 'policy' || (e instanceof ApiError && e.status === 404)
          ? t('err.link_code')
          : e instanceof ApiError && e.code === 'too_many'
            ? t('link.full')
            : errMessage(e),
    );

  return (
    <form className="space-y-3" onSubmit={(e) => (e.preventDefault(), void approve())} data-testid="link-new">
      <Note>{t('link.newIntro')}</Note>
      {scanning ? (
        <QrScanner onWords={scanned} onClose={() => setScanning(false)} />
      ) : (
        <Button testid="link-scan" variant="secondary" disabled={busy} onClick={() => setScanning(true)}>
          {t('link.scan')}
        </Button>
      )}
      <Field
        label={t('link.code')}
        testid="link-new-code"
        maxLength={128}
        autoCapitalize="none"
        autoComplete="off"
        spellCheck={false}
        value={code}
        onChange={(e) => setCode(e.target.value)}
      />
      <Button type="submit" testid="link-new-approve" disabled={busy || code.trim().split(/\s+/).length !== 4}>
        {busy ? t('common.working') : t('link.approve')}
      </Button>
      {done && <Note testid="link-new-done">{t('link.approved')}</Note>}
      <ErrorText msg={err} />
    </form>
  );
}
