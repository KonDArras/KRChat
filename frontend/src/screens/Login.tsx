// Login: a discoverable passkey plus this device's key signing the same challenge.
// No usable kcore account on this device -> recovery.
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { post } from '../api/http.ts';
import { setSession } from '../api/session.ts';
import { authenticate } from '../auth/webauthn.ts';
import { boot, signSession } from '../kcore/client.ts';
import { t } from '../i18n/t.ts';
import { OptionsRes, Session } from '../../../shared/auth.ts';
import { Button, ErrorText, Note, Page, useAction } from './ui.tsx';

export function Login() {
  const navigate = useNavigate();
  const [dev, setDev] = useState<string | null>(null);
  const { busy, err, run } = useAction();

  useEffect(() => {
    boot().then(
      (r) => (r.status === 'ready' && r.dev ? setDev(r.dev) : navigate('/recover', { replace: true })),
      () => navigate('/recover', { replace: true }),
    );
  }, [navigate]);

  const login = () =>
    run(async () => {
      const { options } = await post('/api/auth/login/begin', {}, OptionsRes);
      const credential = await authenticate(options);
      const devSig = await signSession(options.challenge);
      setSession(await post('/api/auth/login/finish', { credential, dev, devSig }, Session));
      navigate('/', { replace: true });
    });

  return (
    <Page title={t('login.title')} testid="login">
      <Note>{t('login.intro')}</Note>
      <Button testid="login-passkey" disabled={busy || !dev} onClick={() => void login()}>
        {t('login.button')}
      </Button>
      <ErrorText msg={err} />
      <Button testid="login-recover" variant="secondary" onClick={() => navigate('/recover')}>
        {t('recover.title')}
      </Button>
      <Button testid="login-link" variant="secondary" onClick={() => navigate('/link')}>
        {t('link.start')}
      </Button>
    </Page>
  );
}
