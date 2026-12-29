import { useCallback, useEffect, useRef, useState } from 'react';
import { createHashRouter, Link, Navigate, Outlet, RouterProvider, useLocation, useNavigate } from 'react-router-dom';
import { t } from './i18n/t.ts';
import { registerSw } from './swRegister.ts';
import { Status, setStatus } from './screens/Status.tsx';
import { post } from './api/http.ts';
import { onSessionLost, resume, token, wasLost } from './api/session.ts';
import { MeRes } from '../../shared/auth.ts';
import type { z } from 'zod';
import { Button, Note, useSession } from './screens/ui.tsx';
import { InviteRoute, Signup } from './screens/Signup.tsx';
import { LinkThisDevice } from './screens/Link.tsx';
import { Login } from './screens/Login.tsx';
import { Recover } from './screens/Recover.tsx';
import { NameForm, Settings } from './screens/Settings.tsx';
import { Admin } from './screens/Admin.tsx';
import { Graffiti } from './screens/Graffiti.tsx';
import { Chat, ChatList } from './screens/Chats.tsx';
import { startPolling } from './chat/sync.ts';
import { enablePush } from './chat/push.ts';
import { CallOverlay } from './screens/Call.tsx';
import { InAppNotice } from './screens/InApp.tsx';
import { inApp } from './inapp.ts';
import { LandingInstall } from './screens/Install.tsx';
import { startP2p } from './chat/p2p.ts';

// The wall is loud where there is nothing to read yet (welcome, login, signup, recovery) and fades elsewhere.
const LOUD = ['/', '/login', '/signup', '/recover'];

function Layout() {
  const s = useSession();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  useEffect(() => onSessionLost(() => navigate('/login', { replace: true })), [navigate]);
  // Launch: resume by this device's key. Until it answers nothing routes (no flash of the landing page).
  const [phase, setPhase] = useState<'resuming' | 'offline' | 'done'>(s ? 'done' : 'resuming');
  const path = useRef(pathname);
  path.current = pathname;
  const open = useCallback(() => {
    setPhase('resuming');
    void resume().then((r) => {
      if (r === 'offline') return setPhase('offline');
      if (r === 'login' && /^\/(chat\/.*|settings|admin)?$/.test(path.current)) navigate('/login', { replace: true });
      setPhase('done');
    });
  }, [navigate]);
  useEffect(() => {
    if (!s) open();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, on mount
  }, []);
  useEffect(() => (s ? startPolling() : undefined), [s]);
  useEffect(() => void (s && startP2p()), [s]);
  const [me, setMe] = useState<z.infer<typeof MeRes> | null>(null);
  useEffect(() => {
    setMe(null);
    if (s)
      post('/api/account/me', {}, MeRes, token()).then((m) => {
        setMe(m);
        // On and permitted: keep this device's endpoint fresh on the server, without asking anything. Off stays off.
        if (m.push && typeof Notification !== 'undefined' && Notification.permission === 'granted') void enablePush(m.vapid, false).catch(() => {});
      }, () => {});
  }, [s]);
  useEffect(() => {
    const f = (e: Event) => setMe((m) => (m ? { ...m, name: (e as CustomEvent<string>).detail } : m));
    window.addEventListener('kc-name', f);
    return () => window.removeEventListener('kc-name', f);
  }, []);
  const [gate, setGate] = useState(inApp); // Shown before any screen, so the invite stays in the address
  const loud = LOUD.includes(pathname) && !(pathname === '/' && s);
  const icon = 'min-h-11 shrink-0 rounded-xl border-2 border-ink px-3 text-sm font-semibold focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray';
  return (
    <>
      <Graffiti quiet={!loud} />
      {s && <CallOverlay />}
      <main className={`relative z-10 mx-auto min-h-screen ${pathname === '/admin' ? 'max-w-md lg:max-w-6xl' : 'max-w-md'} px-4 pb-10 ${loud ? 'pt-[clamp(120px,24vw,280px)]' : 'pt-4'}`}>
        <div className="w-full rounded-[22px] border-[3px] border-ink bg-panel p-5 shadow-[7px_7px_0_#ff2bd6] sm:p-6">
          <header className="mb-5 flex flex-wrap items-start justify-between gap-3">
            <Link to="/" className="min-h-11 rounded-lg focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray">
              <h1 data-testid="app-name" className="kc-wordmark font-marker text-[2.1rem] leading-none">
                <span className="text-neon-ink">Kara</span>
                <span className="text-ink">Chat</span>
              </h1>
              {s ? (
                <>
                  {me?.name && (
                    <bdi data-testid="home-name" className="mt-1.5 block text-sm font-bold">
                      {me.name}
                    </bdi>
                  )}
                  <p className="mt-1.5 text-sm font-semibold text-muted" data-testid="home-handle">
                    {me ? `@${me.handle}` : '…'}
                  </p>
                </>
              ) : (
                <p className="mt-1.5 text-sm text-muted">{t('app.tagline')}</p>
              )}
            </Link>
            <nav className="flex shrink-0 gap-2" aria-label={t('menu.label')}>
              {s && me?.isAdmin && (
                <button data-testid="go-admin" onClick={() => navigate('/admin')} className={icon}>
                  {t('admin.title')}
                </button>
              )}
              {s && (
                <button data-testid="go-settings" onClick={() => navigate('/settings')} className={icon} aria-label={t('settings.title')}>
                  ⚙
                </button>
              )}
            </nav>
          </header>
          {gate ? (
            <InAppNotice onStay={() => setGate(false)} />
          ) : phase === 'resuming' ? (
            <p data-testid="resuming">{t('resume.busy')}</p>
          ) : phase === 'offline' ? (
            <div className="space-y-4">
              <Note>{t('resume.offline')}</Note>
              <Button testid="resume-retry" onClick={open}>
                {t('resume.retry')}
              </Button>
            </div>
          ) : (
            // Settings stays reachable without a name (log out, delete account).
            s && me && !me.name && pathname !== '/settings' ? (
              <div className="space-y-4" data-testid="name-prompt">
                <p className="font-semibold">{t('name.prompt')}</p>
                <NameForm onSaved={() => {}} />
              </div>
            ) : (
              <Outlet />
            )
          )}
        </div>
      </main>
    </>
  );
}

function Home() {
  const s = useSession();
  const navigate = useNavigate();
  if (s) return <ChatList />;
  return (
    <div className="space-y-4" data-testid="landing">
      <Status />
      <Button testid="go-login" onClick={() => navigate('/login')}>
        {t('login.button')}
      </Button>
      <Button testid="go-recover" variant="secondary" onClick={() => navigate('/recover')}>
        {t('recover.title')}
      </Button>
      <Note>{t('home.inviteOnly')}</Note>
      <LandingInstall />
    </div>
  );
}

function RequireSession({ children }: { children: React.ReactNode }) {
  // A lost session (401, expiry) goes to login; an intentional clear() (logout, deletion) goes to the landing page,
  // so a device whose keys were just wiped doesn't bounce through login into recovery.
  return useSession() ? children : <Navigate to={wasLost() ? '/login' : '/'} replace />;
}

const router = createHashRouter([
  {
    element: <Layout />,
    children: [
      { path: '/', element: <Home /> },
      { path: '/invite/:token', element: <InviteRoute /> },
      { path: '/signup', element: <Signup /> },
      { path: '/login', element: <Login /> },
      { path: '/recover', element: <Recover /> },
      { path: '/link', element: <LinkThisDevice /> },
      { path: '/chat/:peer', element: <RequireSession><Chat /></RequireSession> },
      { path: '/settings', element: <RequireSession><Settings /></RequireSession> },
      { path: '/admin', element: <RequireSession><Admin /></RequireSession> },
      { path: '*', element: <Navigate to="/" replace /> },
    ],
  },
]);

export function App() {
  useEffect(() => {
    registerSw((s) => setStatus(undefined, s));
  }, []);
  return <RouterProvider router={router} />;
}
