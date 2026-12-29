// Invite link -> signup wizard: handle + email -> email code -> kcore account (local)
// -> 24 words shown once -> confirm 3 of them -> passkey -> server account. Nothing is committed on the server before
// the user has confirmed the words, so a closed app never leaves an account without its recovery code.
import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { post } from '../api/http.ts';
import { setSession } from '../api/session.ts';
import { register } from '../auth/webauthn.ts';
import { createAccount, reset, signSession } from '../kcore/client.ts';
import { t } from '../i18n/t.ts';
import { EmailVerifyRes, OkRes, RegOptionsRes, Session, SignupStartRes } from '../../../shared/auth.ts';
import { Button, ErrorText, Field, Note, Page, WordsFile, errMessage, useAction } from './ui.tsx';

// The invite token lives in memory only: read from the URL, then the route is replaced so it leaves the address bar.
let invite: string | null = null;

export function InviteRoute() {
  const { token = '' } = useParams();
  const navigate = useNavigate();
  useEffect(() => {
    invite = /^[A-Za-z0-9_-]{22}$/.test(token) ? token : '';
    navigate('/signup', { replace: true });
  }, [token, navigate]);
  return null;
}

type Step = 'checking' | 'invalid' | 'details' | 'emailCode' | 'words' | 'confirm';

// Three distinct random positions (UI choice only, not a secret).
// The words as a plain text file the user saves themselves (user request). Built from a Blob in memory:
// nothing leaves the device.
const downloadWords = (handle: string, words: string[]) => {
  const text = `KaraChat recovery code for @${handle}\n\n${words.map((w, i) => `${i + 1}. ${w}`).join('\n')}\n\n${words.join(' ')}\n`;
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `karachat-recovery-${handle}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};

const pick3 = () => {
  const s = new Set<number>();
  while (s.size < 3) s.add(Math.floor(Math.random() * 24));
  return [...s].sort((a, b) => a - b);
};

export function Signup() {
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>('checking');
  const [pendingId, setPendingId] = useState('');
  const [handle, setHandle] = useState('');
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [words, setWords] = useState<string[]>([]);
  // Public keys and the sealed backup from kcore, sent with signup/complete once the words are confirmed.
  const [made, setMade] = useState<Pick<Awaited<ReturnType<typeof createAccount>>, 'pub' | 'backup'> | null>(null);
  const [ask, setAsk] = useState<number[]>([]);
  const [answers, setAnswers] = useState(['', '', '']);
  const { busy, err, setErr, run } = useAction();

  useEffect(() => {
    if (!invite) return setStep('invalid');
    post('/api/auth/invite/check', { invite }, OkRes).then(
      () => setStep('details'),
      () => setStep('invalid'), // one generic message for unknown, used, expired or revoked
    );
  }, []);

  const conflict = (e: unknown) => errMessage(e, 'err.generic');

  const start = () =>
    run(async () => {
      const r = await post('/api/auth/signup/start', { invite, handle: handle.trim().toLowerCase(), email: email.trim() }, SignupStartRes);
      setPendingId(r.pendingId);
      setCode('');
      setStep('emailCode');
    }, conflict);

  const verifyEmail = () =>
    run(async () => {
      const { acc, dev } = await post('/api/auth/signup/email/verify', { pendingId, code }, EmailVerifyRes);
      await reset(); // a half-finished earlier signup on this device leaves nothing usable
      const a = await createAccount(acc, dev);
      setMade({ pub: a.pub, backup: a.backup });
      setWords(a.words.split(' '));
      setStep('words');
    });

  // Only after the words check out: a fresh 5-minute challenge (writing 24 words down can take longer), the passkey,
  // then the server account. The check passes on the three typed words, or on the whole saved file matching.
  const confirm = (file?: string | null) => {
    const ok = file === undefined ? ask.every((i, n) => answers[n].trim().toLowerCase() === words[i]) : file === words.join(' ');
    if (!ok) return setErr(t('words.mismatch'));
    void run(async () => {
      const { options } = await post('/api/auth/signup/passkey', { pendingId }, RegOptionsRes);
      const credential = await register(options);
      const devSig = await signSession(options.challenge);
      const s = await post('/api/auth/signup/complete', { pendingId, credential, pub: made?.pub, devSig, backup: made?.backup }, Session);
      setSession(s);
      setWords([]);
      setMade(null);
      navigate('/', { replace: true });
    });
  };

  const codeField = (testid: string) => (
    <Field
      label={t('signup.code')}
      testid={testid}
      inputMode="numeric"
      autoComplete="one-time-code"
      maxLength={6}
      value={code}
      onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
    />
  );

  return (
    <Page title={t('signup.title')} testid="signup">
      {step === 'checking' && <Note>{t('signup.checking')}</Note>}
      {step === 'invalid' && (
        <p role="alert" data-testid="invite-invalid" className="rounded-xl border-2 border-magenta bg-magenta/10 p-3 text-sm font-medium text-magenta-ink">
          {t('invite.invalid')}
        </p>
      )}
      {step === 'details' && (
        <form className="space-y-4" onSubmit={(e) => (e.preventDefault(), void start())}>
          <Field label={t('signup.handle')} testid="handle" value={handle} maxLength={20} autoCapitalize="none" onChange={(e) => setHandle(e.target.value)} />
          <Note>{t('signup.handleHint')}</Note>
          <Field label={t('signup.email')} testid="email" type="email" value={email} maxLength={254} onChange={(e) => setEmail(e.target.value)} />
          <Button type="submit" testid="signup-start" disabled={busy || !/^[a-z0-9_]{3,20}$/.test(handle.trim().toLowerCase()) || !email.includes('@')}>
            {t('common.continue')}
          </Button>
        </form>
      )}
      {step === 'emailCode' && (
        <form className="space-y-4" onSubmit={(e) => (e.preventDefault(), void verifyEmail())}>
          <Note>{t('signup.emailSent')}</Note>
          {codeField('email-code')}
          <Button type="submit" testid="email-verify" disabled={busy || code.length !== 6}>
            {t('common.continue')}
          </Button>
        </form>
      )}
      {step === 'words' && (
        <div className="space-y-4">
          <Note>{t('words.intro')}</Note>
          <Button variant="secondary" testid="words-download" onClick={() => downloadWords(handle.trim().toLowerCase(), words)}>
            {t('words.download')}
          </Button>
          <Note>{t('words.downloadHint')}</Note>
          <Note>{t('words.replaceEarlier')}</Note>
          <ol data-testid="words" className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {words.map((w, i) => (
              <li key={i} className="rounded-lg border-2 border-line bg-chip px-3 py-2 font-mono text-base">
                <span className="mr-2 text-muted">{i + 1}.</span>
                <span data-testid="word">{w}</span>
              </li>
            ))}
          </ol>
          <Button
            testid="words-done"
            onClick={() => {
              setAsk(pick3());
              setAnswers(['', '', '']);
              setStep('confirm');
            }}
          >
            {t('words.written')}
          </Button>
        </div>
      )}
      {step === 'confirm' && (
        <form className="space-y-4" onSubmit={(e) => (e.preventDefault(), confirm())}>
          <Note>{t('words.confirmIntro')}</Note>
          <Note>{t('signup.passkeyHint')}</Note>
          <WordsFile testid="words-file" onWords={(w) => !busy && confirm(w)} />
          <Note>{t('words.orType')}</Note>
          {ask.map((i, n) => (
            <Field
              key={i}
              label={`${t('words.word')} ${i + 1}`}
              testid={`confirm-${i + 1}`}
              autoCapitalize="none"
              spellCheck={false}
              value={answers[n]}
              onChange={(e) => setAnswers((a) => a.map((x, m) => (m === n ? e.target.value : x)))}
            />
          ))}
          <div className="flex gap-3">
            <Button variant="secondary" testid="confirm-back" disabled={busy} onClick={() => (setErr(null), setStep('words'))}>
              {t('common.back')}
            </Button>
            <Button type="submit" testid="confirm-words" disabled={busy}>
              {busy ? t('common.working') : t('signup.createPasskey')}
            </Button>
          </div>
        </form>
      )}
      <ErrorText msg={err} />
    </Page>
  );
}
