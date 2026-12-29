// Settings: devices (remove with step-up), invites (create, copy, revoke), account deletion (confirm + step-up).
import { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import { useNavigate } from 'react-router-dom';
import type { z } from 'zod';
import { post } from '../api/http.ts';
import { clear, markSignedOut, setSession, stepUp, token } from '../api/session.ts';
import { canLink, reset } from '../kcore/client.ts';
import { LinkNewDevice } from './Link.tsx';
import { getTheme, onTheme, setTheme, type ThemePref } from '../theme.ts';
import { InstallGuide } from './Install.tsx';
import { Status } from './Status.tsx';
import { NotifySettings } from './Notify.tsx';
import { disablePush } from '../chat/push.ts';
import { syncArchive } from '../chat/sync.ts';
import { t } from '../i18n/t.ts';
import { InviteCreateRes, InviteListRes, MeRes, OkRes, Session } from '../../../shared/auth.ts';
import { DisplayName, normName } from '../../../shared/dir.ts';
import { Button, ErrorText, Field, Note, Page, fmtDate, short, useAction } from './ui.tsx';

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="space-y-3 border-t-2 border-dashed border-line pt-5">
      <h3 className="text-lg font-extrabold">{title}</h3>
      {children}
    </div>
  );
}

/** Sets the public display name. The client normalizes; the server refuses anything that isn't already normal. */
export function NameForm({ initial = '', onSaved }: { initial?: string; onSaved: (name: string) => void }) {
  const [v, setV] = useState(initial);
  const [saved, setSaved] = useState(false);
  const { busy, err, setErr, run } = useAction();
  const submit = () =>
    run(async () => {
      setSaved(false);
      const p = DisplayName.safeParse(normName(v));
      if (!p.success) return void setErr(t('name.bad'));
      await post('/api/account/name', { name: p.data }, OkRes, token());
      setSaved(true);
      onSaved(p.data);
      window.dispatchEvent(new CustomEvent('kc-name', { detail: p.data })); // the header's copy of `me` follows
    });
  return (
    <form className="space-y-3" onSubmit={(e) => (e.preventDefault(), void submit())}>
      <Field label={t('name.label')} testid="name-input" value={v} onChange={(e) => setV(e.target.value)} maxLength={40} />
      <Note>{t('name.public')}</Note>
      <ErrorText msg={err} />
      {saved && <Note testid="name-saved">{t('name.saved')}</Note>}
      <Button testid="name-save" type="submit" disabled={busy || !v.trim()}>
        {t('name.save')}
      </Button>
    </form>
  );
}

function Appearance() {
  const pref = useSyncExternalStore(onTheme, getTheme);
  const opts: ThemePref[] = ['system', 'light', 'dark'];
  return (
    <div role="radiogroup" aria-label={t('theme.title')} className="grid grid-cols-3 gap-2" data-testid="theme">
      {opts.map((o) => (
        <button
          key={o}
          role="radio"
          aria-checked={pref === o}
          data-testid={`theme-${o}`}
          onClick={() => setTheme(o)}
          className={`min-h-11 rounded-xl border-2 border-ink text-sm font-semibold focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray ${
            pref === o ? 'bg-ink text-panel' : 'bg-panel text-ink'
          }`}
        >
          {t(`theme.${o}`)}
        </button>
      ))}
    </div>
  );
}

export function Settings() {
  const navigate = useNavigate();
  const [me, setMe] = useState<z.infer<typeof MeRes> | null>(null);
  const [invites, setInvites] = useState<z.infer<typeof InviteListRes> | null>(null);
  const [link, setLink] = useState('');
  const [copied, setCopied] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [typed, setTyped] = useState('');
  const [linker, setLinker] = useState(false);
  useEffect(() => void canLink().then(setLinker, () => setLinker(false)), []);
  const { busy, err, run } = useAction();

  const load = useCallback(
    () =>
      run(async () => {
        const [m, l] = await Promise.all([post('/api/account/me', {}, MeRes, token()), post('/api/account/invites/list', {}, InviteListRes, token())]);
        setMe(m);
        setInvites(l);
      }),
    [run],
  );
  useEffect(() => void load(), [load]);

  const removeDevice = (dev: string) =>
    run(async () => {
      const stepup = await stepUp();
      setSession(await post('/api/account/devices/remove', { dev, stepup }, Session, token()));
      void syncArchive(true).catch(() => {}); // alone now: new history bundles get a key the removed device lacks
      await load();
    });

  const createInvite = () =>
    run(async () => {
      const r = await post('/api/account/invites/create', {}, InviteCreateRes, token());
      setLink(`${location.origin}/#/invite/${r.token}`);
      setCopied(false);
      setInvites(await post('/api/account/invites/list', {}, InviteListRes, token()));
    });

  const revoke = (id: string) =>
    run(async () => {
      await post('/api/account/invites/revoke', { id }, OkRes, token());
      setInvites(await post('/api/account/invites/list', {}, InviteListRes, token()));
    });

  const deleteAccount = () =>
    run(async () => {
      const stepup = await stepUp();
      await post('/api/account/delete', { stepup }, OkRes, token());
      await reset();
      await navigate('/', { replace: true }); // leave this RequireSession page first, or clear() redirects to login
      markSignedOut();
      clear();
    });

  return (
    <Page title={t('settings.title')} testid="settings">
      <ErrorText msg={err} />
      <Button
        testid="logout"
        variant="secondary"
        onClick={() => {
          // A logged-out device gets no more notifications (best effort: the endpoint also dies with the device).
          void disablePush()
            .catch(() => {})
            .finally(() => {
              void navigate('/', { replace: true });
              markSignedOut();
              clear();
            });
        }}
      >
        {t('home.logout')}
      </Button>

      <Section title={t('settings.profile')}>
        {me?.name && <p className="font-bold" data-testid="settings-name"><bdi>{me.name}</bdi> <span className="text-muted">@{me.handle}</span></p>}
        {me && <NameForm initial={me.name} onSaved={(name) => setMe({ ...me, name })} />}
      </Section>

      <Section title={t('notify.title')}>
        <NotifySettings />
      </Section>

      <Section title={t('theme.title')}>
        <Appearance />
      </Section>

      <Section title={t('install.title')}>
        <InstallGuide />
      </Section>

      <Section title={t('status.title')}>
        <Status />
      </Section>

      <Section title={t('phone.title')}>
        <Button variant="secondary" testid="phone-add" disabled>
          {t('phone.add')}
        </Button>
        <Note>{t('phone.soon')}</Note>
      </Section>

      <Section title={t('devices.title')}>
        <ul className="space-y-2" data-testid="devices">
          {me?.devices.map((d) => (
            <li key={d.dev} className="flex items-center justify-between gap-3" data-testid="device">
              <span className="text-sm">
                {short(d.dev)} · {fmtDate(d.createdAt)} {d.current && <strong>({t('devices.current')})</strong>}
              </span>
              {!d.current && (
                <span className="w-32 shrink-0">
                  <Button variant="secondary" testid="device-remove" disabled={busy} onClick={() => void removeDevice(d.dev)}>
                    {t('devices.remove')}
                  </Button>
                </span>
              )}
            </li>
          ))}
        </ul>
        <Note>{t('devices.limit')}</Note>
      </Section>

      {me && me.devices.length < 2 && (
        <Section title={t('link.newTitle')}>{linker ? <LinkNewDevice onDone={() => void load()} /> : <Note>{t('link.notHere')}</Note>}</Section>
      )}

      <Section title={t('invites.title')}>
        {invites && (
          <Note testid="invite-quota">
            {t('invites.outstanding')}: {invites.outstanding} / {invites.quota}
          </Note>
        )}
        <Button testid="invite-create" disabled={busy} onClick={() => void createInvite()}>
          {t('invites.create')}
        </Button>
        {link && (
          <div className="space-y-2">
            <input readOnly data-testid="invite-link" value={link} className="min-h-11 w-full rounded-xl border-2 border-ink/70 bg-panel px-3 text-sm text-ink focus:border-ink focus:outline-none focus:ring-4 focus:ring-spray/60 font-mono" />
            <Button
              variant="secondary"
              testid="invite-copy"
              onClick={() => void navigator.clipboard?.writeText(link).then(() => setCopied(true), () => {})}
            >
              {copied ? t('invites.copied') : t('invites.copy')}
            </Button>
            <Note>{t('invites.linkHint')}</Note>
          </div>
        )}
        <ul className="space-y-2" data-testid="invites">
          {invites?.invites.map((i) => (
            <li key={i.id} className="flex items-center justify-between gap-3" data-testid="invite">
              <span className="text-sm">
                {short(i.id)} · {t('invites.expires')} {fmtDate(i.expiresAt)}
              </span>
              <span className="w-32 shrink-0">
                <Button variant="secondary" testid="invite-revoke" disabled={busy} onClick={() => void revoke(i.id)}>
                  {t('invites.revoke')}
                </Button>
              </span>
            </li>
          ))}
        </ul>
      </Section>

      <Section title={t('delete.title')}>
        <Note>{t('delete.intro')}</Note>
        {!confirmDelete ? (
          <Button variant="danger" testid="delete-start" onClick={() => setConfirmDelete(true)}>
            {t('delete.button')}
          </Button>
        ) : (
          <form className="space-y-3" onSubmit={(e) => (e.preventDefault(), void deleteAccount())}>
            <Field label={t('delete.typeHandle')} testid="delete-handle" autoCapitalize="none" value={typed} onChange={(e) => setTyped(e.target.value)} />
            <Button type="submit" variant="danger" testid="delete-confirm" disabled={busy || !me || typed.trim().toLowerCase() !== me.handle}>
              {t('delete.confirm')}
            </Button>
            <Button variant="secondary" testid="delete-cancel" onClick={() => (setConfirmDelete(false), setTyped(''))}>
              {t('common.cancel')}
            </Button>
          </form>
        )}
      </Section>
    </Page>
  );
}
