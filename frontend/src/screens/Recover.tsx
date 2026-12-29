// Recovery on a fresh device: email code + the 24 words. The words never leave the device: kcore derives
// the backup id and auth proof, the server releases the backup, kcore decrypts it and makes new device keys.
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ApiError, post } from '../api/http.ts';
import { setSession } from '../api/session.ts';
import { register } from '../auth/webauthn.ts';
import { recoveryProof, reset, restoreAccount, signSession } from '../kcore/client.ts';
import { t } from '../i18n/t.ts';
import { RecoverFetchRes, RecoverStartRes, Session } from '../../../shared/auth.ts';
import { Button, ErrorText, Field, Note, Page, WordsFile, errMessage, useAction } from './ui.tsx';

export function Recover() {
  const navigate = useNavigate();
  const [step, setStep] = useState<'email' | 'code'>('email');
  const [email, setEmail] = useState('');
  const [recoveryId, setRecoveryId] = useState('');
  const [code, setCode] = useState('');
  const [words, setWords] = useState('');
  const { busy, err, setErr, run } = useAction();

  const start = () =>
    run(async () => {
      const r = await post('/api/auth/recover/start', { email: email.trim() }, RecoverStartRes);
      setRecoveryId(r.recoveryId);
      setStep('code');
    });

  // A bad checksum or an unknown word is reported as such; any server refusal stays generic.
  const mapErr = (e: unknown) =>
    e === 'bad_code' || e === 'decrypt_failed' ? t('err.words') : e instanceof ApiError && e.status === 404 ? t('err.recover') : errMessage(e, 'err.recover');

  const recover = () =>
    run(async () => {
      const w = words.trim().toLowerCase().split(/\s+/).join(' ');
      const { backupId, backupAuth } = await recoveryProof(w);
      const f = await post('/api/auth/recover/fetch', { recoveryId, code, backupId, backupAuth }, RecoverFetchRes);
      await reset(); // the user chose to recover: whatever this device held is replaced
      const { pub } = await restoreAccount(w, f.backup, f.arks, f.acc, f.dev);
      const credential = await register(f.options);
      const devSig = await signSession(f.options.challenge);
      setSession(await post('/api/auth/recover/complete', { recoveryId, credential, pub, devSig }, Session));
      setWords('');
      navigate('/', { replace: true });
    }, mapErr);

  return (
    <Page title={t('recover.title')} testid="recover">
      {step === 'email' ? (
        <form className="space-y-4" onSubmit={(e) => (e.preventDefault(), void start())}>
          <Note>{t('recover.intro')}</Note>
          <Field label={t('signup.email')} testid="recover-email" type="email" maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)} />
          <Button type="submit" testid="recover-start" disabled={busy || !email.includes('@')}>
            {t('common.continue')}
          </Button>
        </form>
      ) : (
        <form className="space-y-4" onSubmit={(e) => (e.preventDefault(), void recover())}>
          <Note>{t('recover.codeSent')}</Note>
          <Field
            label={t('signup.code')}
            testid="recover-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
          />
          <WordsFile testid="recover-file" onWords={(w) => (w ? (setErr(null), setWords(w)) : setErr(t('err.wordsFile')))} />
          <label className="block space-y-1">
            <span className="text-sm font-semibold text-ink">{t('recover.words')}</span>
            <textarea
              data-testid="recover-words"
              rows={4}
              maxLength={300}
              autoCapitalize="none"
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-xl border-2 border-ink/70 bg-panel p-3 font-mono text-base text-ink focus:border-ink focus:outline-none focus:ring-4 focus:ring-spray/60"
              value={words}
              onChange={(e) => setWords(e.target.value)}
            />
          </label>
          <Note>{t('recover.passkeyHint')}</Note>
          <Button type="submit" testid="recover-submit" disabled={busy || code.length !== 6 || words.trim().split(/\s+/).length !== 24}>
            {busy ? t('common.working') : t('recover.submit')}
          </Button>
        </form>
      )}
      <ErrorText msg={err} />
      {step === 'email' && (
        <>
          <Note>{t('link.orLink')}</Note>
          <Button testid="recover-link" variant="secondary" onClick={() => navigate('/link')}>
            {t('link.start')}
          </Button>
        </>
      )}
    </Page>
  );
}
