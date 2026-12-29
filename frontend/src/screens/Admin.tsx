// Admin: every account in a table on a computer and as a list on a phone; pick one to disable it, disable
// its whole invite chain or set its invite quota. Every change needs a fresh passkey assertion; the server checks the
// admin flag in the database, this screen only hides.
import { useCallback, useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import type { z } from 'zod';
import { post } from '../api/http.ts';
import { stepUp, token } from '../api/session.ts';
import { t } from '../i18n/t.ts';
import { AdminListRes, BackupMakeRes, BackupRes, ChainDisableRes, LookupRes, MeRes, OkRes, SettingsRes } from '../../../shared/auth.ts';
import { save } from '../chat/files.ts';
import { Button, ErrorText, Field, Note, Page, fmtDate, short, useAction } from './ui.tsx';

type Row = z.infer<typeof AdminListRes>['people'][number];
const STATUS = { active: 'admin.active', disabled: 'admin.off', deleted: 'admin.deleted' } as const;

/** What this server does for everyone. Each switch says what it means before it is used. */
function ServerSettings() {
  const [s, setS] = useState<z.infer<typeof SettingsRes> | null>(null);
  const { busy, err, run } = useAction();
  const load = useCallback(async () => setS(await post('/api/admin/settings', {}, SettingsRes, token())), []);
  useEffect(() => void run(load), [load, run]);
  if (!s) return <ErrorText msg={err} />;
  return (
    <section className="space-y-2 rounded-xl border-2 border-ink p-4" data-testid="admin-settings">
      <h3 className="font-bold">{t('admin.server')}</h3>
      <label className="flex min-h-11 cursor-pointer items-center gap-3">
        <input
          type="checkbox"
          role="switch"
          data-testid="admin-relay"
          className="h-6 w-6 shrink-0 accent-magenta"
          disabled={busy || s.relayReady === false}
          checked={s.relay && s.relayReady !== false}
          onChange={(e) => {
            const relay = e.target.checked;
            void run(async () => {
              await post('/api/admin/settings/set', { relay, stepup: await stepUp() }, OkRes, token());
              await load();
            });
          }}
        />
        <span className="font-semibold">{t('admin.relay')}</span>
      </label>
      <Note testid="admin-relay-note">{t(s.relayReady === false ? 'admin.relayMissing' : s.relayReady ? 'admin.relayNote' : 'admin.relayAws')}</Note>
      <ErrorText msg={err} />
    </section>
  );
}

/** Backups (I59): off until turned on; then a button saves one encrypted file, and its code is shown next to it. */
function Backups() {
  const [s, setS] = useState<z.infer<typeof BackupRes> | null>(null);
  const [code, setCode] = useState('');
  const { busy, err, run } = useAction();
  const load = useCallback(async () => setS(await post('/api/admin/backup', {}, BackupRes, token())), []);
  useEffect(() => void run(load), [load, run]);
  if (!s) return <ErrorText msg={err} />;
  if (!s.ready) return null;
  return (
    <section className="mt-4 space-y-2 rounded-xl border-2 border-ink p-4" data-testid="admin-backup">
      <h3 className="font-bold">{t('backup.title')}</h3>
      <label className="flex min-h-11 cursor-pointer items-center gap-3">
        <input
          type="checkbox"
          role="switch"
          data-testid="backup-on"
          className="h-6 w-6 shrink-0 accent-magenta"
          disabled={busy}
          checked={s.on}
          onChange={(e) => {
            const on = e.target.checked;
            if (!on && !window.confirm(t('backup.confirmOff'))) return;
            void run(async () => {
              await post('/api/admin/backup/set', { on, stepup: await stepUp() }, OkRes, token());
              setCode('');
              await load();
            });
          }}
        />
        <span className="font-semibold">{t('backup.switch')}</span>
      </label>
      <Note>{t('backup.note')}</Note>
      {s.on && (
        <>
          <p className="text-sm" data-testid="backup-last">
            {s.last ? `${t('backup.last')}: ${fmtDate(s.last)}` : t('backup.never')}
          </p>
          <Button
            testid="backup-make"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                const r = await post('/api/admin/backup/make', { stepup: await stepUp() }, BackupMakeRes, token());
                save(Uint8Array.from(atob(r.file), (c) => c.charCodeAt(0)), `karachat-${new Date().toISOString().slice(0, 10)}.kcbackup`);
                setCode(r.code);
                await load();
              })
            }
          >
            {t('backup.make')}
          </Button>
          {code && (
            <div className="space-y-1 rounded-xl border-2 border-neon bg-neon/15 p-3" role="status">
              <p className="text-sm">{t('backup.code')}</p>
              <p data-testid="backup-code" className="select-all break-all font-mono text-lg font-bold">
                {code}
              </p>
              <p className="text-sm">{t('backup.keep')}</p>
            </div>
          )}
        </>
      )}
      <ErrorText msg={err} />
    </section>
  );
}

export function Admin() {
  const [isAdmin, setIsAdmin] = useState<boolean | null>(null);
  const [rows, setRows] = useState<Row[] | null>(null);
  const [q, setQ] = useState('');
  const [found, setFound] = useState<(z.infer<typeof LookupRes> & { handle: string }) | null>(null);
  const [quota, setQuota] = useState('5');
  const [done, setDone] = useState('');
  const { busy, err, run } = useAction();

  const load = useCallback(async () => setRows((await post('/api/admin/list', {}, AdminListRes, token())).people), []);
  useEffect(() => {
    post('/api/account/me', {}, MeRes, token()).then(
      (m) => {
        setIsAdmin(m.isAdmin);
        if (m.isAdmin) void run(load);
      },
      () => setIsAdmin(false),
    );
  }, [load, run]);
  if (isAdmin === false) return <Navigate to="/" replace />;

  const find = q.trim().toLowerCase().replace(/^@/, '');
  const shown = (rows ?? []).filter((r) => r.handle.includes(find));
  const fetchOne = async (handle: string) => {
    const r = await post('/api/admin/lookup', { handle }, LookupRes, token());
    setFound({ ...r, handle });
    const row = rows?.find((x) => x.handle === handle);
    if (row) setQuota(String(Math.min(row.quota, 50)));
  };
  const pick = (handle: string) => run(async () => (setDone(''), await fetchOne(handle)));
  const act = (f: (stepup: Awaited<ReturnType<typeof stepUp>>, acc: string) => Promise<string>) =>
    run(async () => {
      if (!found) return;
      setDone('');
      setDone(await f(await stepUp(), found.acc));
      await load();
      await fetchOne(found.handle);
    });
  const cell = 'px-3 py-2 text-left';

  return (
    <Page title={t('admin.title')} testid="admin">
      {isAdmin && <ServerSettings />}
      {isAdmin && <Backups />}
      <div className="mt-5 gap-6 space-y-5 lg:grid lg:grid-cols-[minmax(0,1fr)_20rem] lg:space-y-0">
        <div className="min-w-0 space-y-3">
          <form className="flex items-end gap-3" onSubmit={(e) => (e.preventDefault(), void pick(find))}>
            <span className="flex-1">
              <Field label={t('admin.filter')} testid="admin-handle" type="search" autoCapitalize="none" maxLength={20} value={q} onChange={(e) => setQ(e.target.value)} />
            </span>
            <span className="w-28 shrink-0">
              <Button type="submit" testid="admin-lookup" disabled={busy || find.length < 3}>
                {t('admin.lookup')}
              </Button>
            </span>
          </form>
          <h3 className="font-bold">
            {t('admin.people')} {rows && <span className="text-muted">({shown.length})</span>}
          </h3>
          <div className="max-h-[45vh] overflow-auto rounded-xl border-2 border-ink lg:max-h-[65vh]">
            <table className="w-full text-sm" data-testid="admin-table">
              <thead className="sticky top-0 bg-chip">
                <tr>
                  <th className={cell}>{t('signup.handle')}</th>
                  <th className={cell}>{t('admin.status')}</th>
                  <th className={`${cell} hidden lg:table-cell`}>{t('admin.role')}</th>
                  <th className={`${cell} hidden lg:table-cell`}>{t('admin.devices')}</th>
                  <th className={`${cell} hidden lg:table-cell`}>{t('admin.quota')}</th>
                  <th className={`${cell} hidden lg:table-cell`}>{t('admin.invitedBy')}</th>
                  <th className={`${cell} hidden lg:table-cell`}>{t('admin.joined')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.acc} className={`border-t-2 border-line ${found?.acc === r.acc ? 'bg-neon/25' : 'hover:bg-chip'}`}>
                    <td className="px-1">
                      <button data-testid={`admin-row-${r.handle}`} disabled={busy} onClick={() => void pick(r.handle)} className="min-h-11 w-full px-2 text-left font-bold underline-offset-2 hover:underline">
                        @{r.handle}
                      </button>
                    </td>
                    <td className={`${cell} ${r.status === 'active' ? '' : 'font-bold text-magenta-ink'}`}>{t(STATUS[r.status])}</td>
                    <td className={`${cell} hidden lg:table-cell`}>{t(r.isAdmin ? 'admin.isAdmin' : 'admin.member')}</td>
                    <td className={`${cell} hidden lg:table-cell`}>{r.devices}</td>
                    <td className={`${cell} hidden lg:table-cell`}>{r.isAdmin ? '∞' : r.quota}</td>
                    <td className={`${cell} hidden lg:table-cell`}>{r.invitedBy ? `@${r.invitedBy}` : '–'}</td>
                    <td className={`${cell} hidden whitespace-nowrap lg:table-cell`}>{r.createdAt ? fmtDate(r.createdAt) : '–'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="space-y-3 lg:sticky lg:top-4 lg:self-start">
          {!found && <Note testid="admin-pick">{t('admin.pickOne')}</Note>}
          {found && (
            <div className="space-y-3 rounded-xl border-2 border-ink p-4" data-testid="admin-result">
              <h3 className="truncate text-xl font-extrabold">@{found.handle}</h3>
              <Note>
                {short(found.acc)} · {t('admin.status')}: <span data-testid="admin-status" data-status={found.status}>{t(STATUS[found.status])}</span> · {t('admin.children')}: {found.children}
              </Note>
              <div className="flex items-end gap-3">
                <Field label={t('admin.quota')} testid="admin-quota" type="number" min={0} max={50} value={quota} onChange={(e) => setQuota(e.target.value)} />
                <span className="w-24 shrink-0">
                  <Button
                    variant="secondary"
                    testid="admin-quota-set"
                    disabled={busy || !/^\d{1,2}$/.test(quota) || Number(quota) > 50}
                    onClick={() => void act(async (stepup, acc) => (await post('/api/admin/quota', { acc, quota: Number(quota), stepup }, OkRes, token()), t('admin.quotaSet')))}
                  >
                    {t('admin.set')}
                  </Button>
                </span>
              </div>
              <Button
                variant="danger"
                testid="admin-disable"
                disabled={busy || found.status !== 'active'}
                onClick={() => window.confirm(t('admin.confirm')) && void act(async (stepup, acc) => (await post('/api/admin/disable', { acc, stepup }, OkRes, token()), t('admin.disabled')))}
              >
                {t('admin.disable')}
              </Button>
              <Button
                variant="danger"
                testid="admin-chain"
                disabled={busy}
                onClick={() =>
                  window.confirm(t('admin.confirmChain')) &&
                  void act(async (stepup, acc) => {
                    const r = await post('/api/admin/chain/disable', { acc, stepup }, ChainDisableRes, token());
                    return `${t('admin.chainDisabled')}: ${r.disabled}`;
                  })
                }
              >
                {t('admin.chain')}
              </Button>
            </div>
          )}
          {done && (
            <p role="status" data-testid="admin-done" className="rounded-xl border-2 border-neon bg-neon/15 p-3 text-sm text-ink">
              {done}
            </p>
          )}
          <ErrorText msg={err} />
        </div>
      </div>
    </Page>
  );
}
