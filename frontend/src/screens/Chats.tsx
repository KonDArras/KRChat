// Chat list (the logged-in home), the 1:1 and group chat screen. Message text, names and handles
// render as React text only (I14).
import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import * as K from '../kcore/client.ts';
import type { ChatT, FileT, MsgT, P2pT, PrevT } from '../kcore/protocol.ts';
import { MAX_NAME, MAX_TEXT } from '../kcore/protocol.ts';
import { KeyChanged, attach, block, createGroup, editGroup, flush, leaveGroup, markContacts, markRead, onChats, react, rekey, rename, restart, send, startChat, unsend, type Picked } from '../chat/sync.ts';
import { AUTO_BYTES, autoPreview, download, fetchPreview, firstLink, forget, inlineType, keepImage, openLink, prepare, save, unfurlable, urlOf, type Preview } from '../chat/files.ts';
import { session } from '../api/session.ts';
import { t } from '../i18n/t.ts';
import { Button, ErrorText, Field, Note, useAction } from './ui.tsx';
import { InstallBanner, IosWordsNotice } from './Install.tsx';
import { acceptRequest, matches, refreshPeople, useName, usePeople } from '../chat/people.ts';
import { embedOf, type Embed } from '../chat/embed.ts';
import { vcardEmails } from '../chat/vcard.ts';
import { NotifyBanner } from './Notify.tsx';
import { call } from '../call/call.ts';
import { drop, fetchBig, onP2p, saveBig, sendBig, stateOf, type P2pState } from '../chat/p2p.ts';
import { MAX_FILE, MAX_P2P } from '../../../shared/files.ts';

const time = (ms: number) => {
  const d = new Date(ms);
  const loc = 'en-GB';
  return d.toDateString() === new Date().toDateString()
    ? d.toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString(loc, { day: 'numeric', month: 'short' });
};
export const title = (c: ChatT) => (c.room ? c.handle || t('group.unnamed') : `@${c.handle}`);
/** A group's title carries the 👥 marker everywhere, so a group named like a person never passes for a 1:1. */
const Title = ({ c }: { c: ChatT }) => (
  <>
    {c.room && <span aria-hidden="true">👥 </span>}
    {c.room ? title(c) : <Who acc={c.peer} handle={c.handle} />}
  </>
);
/** A person as `name @handle` (I53: the name is React text inside <bdi>, never alone, always with the handle). */
function Who({ acc, handle }: { acc: string; handle: string }) {
  const name = useName(acc);
  return (
    // Only the name truncates: the @handle never shrinks, so a long name can never push it out of sight.
    <span className="flex min-w-0 max-w-full items-baseline gap-1">
      {name && <bdi className="min-w-0 truncate">{name}</bdi>}
      <span className={name ? 'shrink-0 font-normal text-muted' : 'shrink-0'}>@{handle}</span>
    </span>
  );
}
const REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

/** Re-reads from the worker whenever sync says one of `peers` (or any, if undefined) changed. */
function useChats<T>(load: () => Promise<T>, peer?: string): [T | null, () => void, string | null] {
  const [v, setV] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const reload = useCallback(() => {
    load().then(setV, () => setErr(t('err.generic')));
  }, [load]);
  useEffect(() => {
    reload();
    return onChats((ps) => (!peer || ps.includes(peer)) && reload());
  }, [reload, peer]);
  return [v, reload, err];
}

function KeyWarning({ k, onDone }: { k: KeyChanged; onDone: () => void }) {
  const { busy, err, run } = useAction();
  // A contact whose old key the user verified gets a stronger warning (no pin yet: nothing to say).
  const [wasVerified, setWasVerified] = useState(false);
  useEffect(() => void K.safety(k.profile.acc).then((s) => setWasVerified(s.verified || s.was), () => {}), [k.profile.acc]);
  return (
    <div data-testid="key-changed" className="space-y-3 rounded-xl border-2 border-magenta bg-magenta/10 p-3">
      <p className="text-sm font-semibold text-magenta-ink">@{k.profile.handle}: {t('chat.keyChanged')}</p>
      {wasVerified && (
        <p data-testid="key-was-verified" className="text-sm font-bold text-magenta-ink">
          {t('safety.keyWasVerified')}
        </p>
      )}
      <ErrorText msg={err} />
      <Button testid="key-accept" variant="danger" disabled={busy} onClick={() => run(async () => (await K.acceptKey(k.profile.acc, k.profile.identityPk), onDone()))}>
        {t('chat.keyAccept')}
      </Button>
    </div>
  );
}

/** The safety number of a 1:1 contact, to compare in person or on a call, and the verified mark. */
function Safety({ peer, handle, rev }: { peer: string; handle: string; rev: unknown }) {
  const [s, setS] = useState<{ number: string; verified: boolean; was: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const { busy, err, run } = useAction();
  const load = useCallback(() => void K.safety(peer).then(setS, () => setS(null)), [peer]);
  useEffect(load, [load, rev]); // `rev`: every chat reload, so an accepted key change shows at once
  if (!s) return null; // no pinned key yet
  const mark = (number: string | null) =>
    run(async () => {
      try {
        await K.verify(peer, number);
      } finally {
        load(); // a key that changed since the digits were shown: show the new ones
      }
    });
  return (
    <div data-testid="safety" className="space-y-2 rounded-xl border-2 border-line p-3">
      <button data-testid="safety-toggle" onClick={() => setOpen(!open)} className="flex min-h-11 w-full items-center justify-between gap-2 text-left text-sm font-semibold">
        <span>{t('safety.title')}</span>
        <span data-testid="safety-state" className={s.verified ? 'text-ink' : 'text-muted'}>
          {t(s.verified ? 'safety.verified' : 'safety.unverified')}
        </span>
      </button>
      {s.was && !s.verified && <p data-testid="safety-was" className="text-sm font-semibold text-magenta-ink">{t('safety.was')}</p>}
      {open && (
        <div className="space-y-3">
          <p data-testid="safety-number" aria-label={s.number} className="grid grid-cols-4 gap-x-3 gap-y-1 font-mono text-base tracking-wider">
            {s.number.match(/.{5}/g)!.map((g, i) => (
              <span key={i}>{g}</span>
            ))}
          </p>
          <Note>{t('safety.explain').replace('{handle}', handle)}</Note>
          <ErrorText msg={err} />
          {s.verified ? (
            <Button testid="safety-unmark" variant="secondary" disabled={busy} onClick={() => mark(null)}>
              {t('safety.unmark')}
            </Button>
          ) : (
            <Button testid="safety-mark" disabled={busy} onClick={() => mark(s.number)}>
              {t('safety.mark')}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

const TINTS = ['bg-neon', 'bg-magenta', 'bg-spray'];
/** A round initial, coloured by the name, so people are easy to tell apart at a glance. */
function Avatar({ name, group }: { name: string; group?: boolean }) {
  const n = [...name].reduce((a, ch) => a + ch.charCodeAt(0), 0);
  return (
    <span aria-hidden="true" className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-full border-2 border-ink text-lg font-extrabold uppercase text-black ${TINTS[n % TINTS.length]}`}>
      {group ? '👥' : name.slice(0, 1)}
    </span>
  );
}

/** Tick people from the server's list; `skip`: already in. */
function PeoplePicker({ picked, onPick, skip = [] }: { picked: string[]; onPick: (handles: string[]) => void; skip?: string[] }) {
  const people = usePeople();
  const [q, setQ] = useState('');
  const rows = (people ?? []).filter((p) => !skip.includes(p.acc));
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-semibold">{t('people.pick')}</legend>
      {rows.length > 8 && <Field label={t('people.search')} testid="pick-search" type="search" value={q} onChange={(e) => setQ(e.target.value)} autoCapitalize="none" />}
      {people && rows.length === 0 && <Note>{t('people.none')}</Note>}
      <ul className="max-h-64 overflow-y-auto">
        {rows
          .filter((p) => picked.includes(p.handle) || matches(q, p.handle, p.idx))
          .map((p) => (
            <li key={p.acc}>
              <label className="flex min-h-12 cursor-pointer items-center gap-3 py-1">
                <input
                  type="checkbox"
                  data-testid={`pick-${p.handle}`}
                  className="h-5 w-5 shrink-0 accent-magenta"
                  checked={picked.includes(p.handle)}
                  onChange={(e) => onPick(e.target.checked ? [...picked, p.handle] : picked.filter((h) => h !== p.handle))}
                />
                <span className="min-w-0 flex-1 font-bold">
                  <Who acc={p.acc} handle={p.handle} />
                </span>
              </label>
            </li>
          ))}
      </ul>
    </fieldset>
  );
}

function NewGroup() {
  const navigate = useNavigate();
  const [name, setName] = useState('');
  const [handles, setHandles] = useState<string[]>([]);
  const [changed, setChanged] = useState<KeyChanged | null>(null);
  const { busy, err, run } = useAction();
  const go = () =>
    run(
      async () => {
        setChanged(null);
        navigate(`/chat/${await createGroup(name.trim(), handles)}`);
      },
      (e) => (e instanceof KeyChanged ? (setChanged(e), '') : null),
    );
  return (
    <form
      className="space-y-3 rounded-xl border-2 border-dashed border-line p-3"
      data-testid="new-group-form"
      onSubmit={(e) => {
        e.preventDefault();
        void go();
      }}
    >
      <Field label={t('group.name')} testid="group-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={MAX_NAME} />
      <PeoplePicker picked={handles} onPick={setHandles} />
      <Button testid="group-create" type="submit" disabled={busy || !name.trim() || !handles.length}>
        {t('group.create')}
      </Button>
      <ErrorText msg={err} />
      {changed && <KeyWarning k={changed} onDone={() => void go()} />}
    </form>
  );
}

/** The Contact Picker (Android Chrome); not in the TS DOM types yet. */
type Picker = { select(props: ['email'], opts: { multiple: true }): Promise<{ email?: string[] }[]> };
const picker = () => (navigator as Navigator & { contacts?: Picker }).contacts;

/** Friends from the address book: opt-in, emails only, hashed on the device. */
function FindFriends() {
  const navigate = useNavigate();
  const [found, setFound] = useState<{ acc: string; handle: string }[] | null>(null);
  const { busy, err, run } = useAction();
  return (
    <div className="space-y-2" data-testid="find-friends">
      <Note>{t('contacts.intro')}</Note>
      {picker() && (
        <Button testid="contacts-pick" variant="secondary" disabled={busy} onClick={() => void run(async () => setFound(await markContacts((await picker()!.select(['email'], { multiple: true })).flatMap((c) => c.email ?? []))))}>
          {t('contacts.pick')}
        </Button>
      )}
      <label className="block text-sm font-bold">
        {t('contacts.file')}
        <input
          data-testid="contacts-file"
          type="file"
          accept=".vcf,text/vcard,text/x-vcard"
          disabled={busy}
          className="mt-1 block w-full text-sm"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = '';
            if (!f) return;
            void run(async () => {
              if (f.size > 1_048_576) throw new Error(t('contacts.tooBig'));
              setFound(await markContacts(vcardEmails(await f.text())));
            });
          }}
        />
      </label>
      <ErrorText msg={err} />
      {found && found.length === 0 && <Note testid="contacts-none">{t('contacts.none')}</Note>}
      <ul className="divide-y-2 divide-dashed divide-line" data-testid="contacts-found">
        {found?.map((m) => (
          <li key={m.acc} className="flex items-center justify-between gap-3 py-2">
            <span className="truncate font-bold">@{m.handle}</span>
            <Button testid={`contact-${m.handle}`} disabled={busy} onClick={() => void run(async () => navigate(`/chat/${await startChat(m.handle)}`))}>
              {t('contacts.chat')}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

const row = 'flex min-h-14 w-full items-center gap-3 py-2 text-left focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-spray disabled:opacity-60';

function Section({ title, testid, children }: { title: string; testid: string; children: React.ReactNode }) {
  return (
    <section data-testid={testid} className="space-y-1">
      <h2 className="text-lg font-extrabold">{title}</h2>
      {children}
    </section>
  );
}

/** Home: one search box over everything, message requests, your chats, then everyone else on this server. */
export function ChatList() {
  const navigate = useNavigate();
  const [list] = useChats(K.chats);
  const people = usePeople();
  const [q, setQ] = useState('');
  const [group, setGroup] = useState(false);
  const [friends, setFriends] = useState(false);
  const [changed, setChanged] = useState<KeyChanged | null>(null);
  const { busy, err, run } = useAction();
  const open = (handle: string) =>
    run(
      async () => {
        setChanged(null);
        navigate(`/chat/${await startChat(handle)}`);
      },
      (e) => (e instanceof KeyChanged ? (setChanged(e), '') : null),
    );
  const find = q.trim();
  const byAcc = new Map(people?.map((p) => [p.acc, p]));
  const asks = (c: ChatT) => !c.room && byAcc.get(c.peer)?.rel === 'received';
  const match = (c: ChatT) => matches(q, c.handle, byAcc.get(c.peer)?.idx);
  const requests = (list ?? []).filter((c) => asks(c) && match(c));
  const chats = (list ?? []).filter((c) => !asks(c) && match(c));
  const known = new Set(list?.map((c) => c.peer));
  const others = (people ?? []).filter((p) => !known.has(p.acc) && matches(q, p.handle, p.idx));
  const nothing = find && list && people && !requests.length && !chats.length && !others.length;
  return (
    <div className="space-y-5" data-testid="home">
      <Field label={t('people.search')} testid="people-search" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('people.searchHint')} maxLength={60} autoCapitalize="none" />
      <ErrorText msg={err} />
      {changed && <KeyWarning k={changed} onDone={() => void open(changed.profile.handle)} />}
      {nothing && <Note testid="search-none">{t('people.noMatch')}</Note>}
      {requests.length > 0 && (
        <Section title={t('people.requests')} testid="requests">
          <ul className="space-y-2">
            {requests.map((c) => (
              <li key={c.peer} className="flex items-center gap-2 rounded-xl border-2 border-ink bg-neon/15 px-3">
                <button data-testid={`chat-${c.handle}`} onClick={() => navigate(`/chat/${c.peer}`)} className={`${row} min-w-0 flex-1`}>
                  <Avatar name={c.handle} />
                  <span className="min-w-0">
                    <span className="block truncate font-bold">
                      <Title c={c} />
                    </span>
                    <span className="block truncate text-sm text-muted">{c.last}</span>
                  </span>
                </button>
                <button
                  data-testid={`accept-${c.handle}`}
                  disabled={busy}
                  onClick={() => void run(() => acceptRequest(c.peer))}
                  className="min-h-11 shrink-0 rounded-xl border-2 border-ink bg-neon px-3 text-sm font-bold text-black"
                >
                  {t('people.accept')}
                </button>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {(!find || chats.length > 0) && (
        <Section title={t('people.chats')} testid="chats">
          {list && list.length === 0 && <Note testid="chats-empty">{t('chat.empty')}</Note>}
          <ul className="kc-rise divide-y-2 divide-dashed divide-line" data-testid="chat-list">
            {chats.map((c) => (
              <li key={c.peer}>
                <button data-testid={`chat-${c.handle}`} onClick={() => navigate(`/chat/${c.peer}`)} className={row}>
                  <Avatar name={c.handle || '?'} group={!!c.room} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-bold">
                      <Title c={c} />
                    </span>
                    <span className="block truncate text-sm text-muted">{c.broken ? t('chat.brokenShort') : c.gone ? t('group.gone') : c.last}</span>
                  </span>
                  <span className="shrink-0 text-xs text-muted">{time(c.at)}</span>
                </button>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {!find && (
        <>
          <Button testid="new-group" variant="secondary" onClick={() => setGroup(!group)}>
            {t('chat.newGroup')}
          </Button>
          {group && <NewGroup />}
        </>
      )}
      {(!find || others.length > 0) && (
        <Section title={t('people.everyone')} testid="people">
          {people && !find && others.length === 0 && <Note testid="people-empty">{t(people.length ? 'people.allChats' : 'people.none')}</Note>}
          <ul className="kc-rise divide-y-2 divide-dashed divide-line">
            {others.map((p) => (
              <li key={p.acc}>
                <button data-testid={`person-${p.handle}`} disabled={busy} onClick={() => void open(p.handle)} className={row}>
                  <Avatar name={p.handle} />
                  <span className="min-w-0 flex-1 font-bold">
                    <Who acc={p.acc} handle={p.handle} />
                  </span>
                  <span className="shrink-0 rounded-full border-2 border-ink px-3 py-1 text-xs font-bold">{t('people.message')}</span>
                </button>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {!find && (
        <>
          <Button testid="invite-friend" variant="secondary" onClick={() => navigate('/settings')}>
            {t('people.invite')}
          </Button>
          <button data-testid="find-friends-open" onClick={() => setFriends(!friends)} className="min-h-11 w-full text-sm font-semibold underline">
            {t('contacts.find')}
          </button>
          {friends && <FindFriends />}
          <NotifyBanner />
          <InstallBanner />
          <IosWordsNotice />
        </>
      )}
    </div>
  );
}

function Ticks({ m }: { m: MsgT }) {
  if (!m.mine) return null;
  const [mark, label] =
    m.st === 'pending' ? ['', t('chat.pending')] : m.st === 'failed' ? ['', t('chat.failed')] : m.st === 'read' ? ['✓✓', t('chat.read')] : m.st === 'delivered' ? ['✓✓', t('chat.delivered')] : ['✓', t('chat.sent')];
  return (
    <span data-testid="ticks" data-st={m.st} title={label} aria-label={label} className={m.st === 'read' ? 'font-bold text-neon-ink' : ''}>
      {' · '}
      {mark || label}
    </span>
  );
}

const kib = (n: number) => (n < 1_048_576 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1_048_576).toFixed(1)} MB`);
/** A quoted or listed message: its text, or a 📎 marker for a file alone. */
const gist = (m: MsgT) => m.text || (m.file ?? m.p2p ? `📎 ${(m.file ?? m.p2p)!.n}` : '');

/**
 * A file in a message (I42). Images up to 5 MB load by themselves and show inline only if their bytes are a
 * JPEG or GIF of ≤ 16 MP; everything else is a download, saved as application/octet-stream.
 */
/** A native progress bar (0..1) with the percentage, for uploads and downloads. */
function Bar({ done, testid }: { done: number; testid: string }) {
  return (
    <span className="flex w-full items-center gap-2" role="status" data-testid={testid}>
      <progress value={done} max={1} className="h-2 min-w-0 flex-1 accent-ink" />
      <span className="shrink-0 text-xs tabular-nums">{Math.round(done * 100)}%</span>
    </span>
  );
}

function Attachment({ peer, mid, part, f }: { peer: string; mid: string; part: 'f' | 'i'; f: FileT }) {
  const key = `${mid}:${part}`;
  const [own, setUrl] = useState(urlOf(key));
  const url = own ?? urlOf(key); // our own photo, kept by the send after this mounted
  const [st, setSt] = useState<'idle' | 'busy' | 'failed'>('idle');
  const [done, setDone] = useState(0);
  const got = useRef<Uint8Array | null>(null);
  const tried = useRef(false); // auto-load once per mount, not on every history reload
  const load = useCallback(
    async (keep: boolean) => {
      setSt('busy');
      setDone(0);
      try {
        const b = got.current ?? (got.current = await download(peer, mid, part, f, setDone));
        const ty = inlineType(b);
        if (ty) setUrl(keepImage(key, b, ty));
        else if (keep) save(b, f.n);
        setSt('idle');
      } catch {
        setSt('failed');
      }
    },
    [peer, mid, part, f, key],
  );
  const auto = f.m.startsWith('image/') && f.s <= AUTO_BYTES;
  useEffect(() => {
    if (auto && !tried.current && !urlOf(key)) {
      tried.current = true;
      void load(false);
    }
  }, [auto, key, load]);
  if (url)
    return (
      <img
        src={url}
        alt={part === 'i' ? '' : f.n}
        data-testid={part === 'i' ? 'prev-img' : 'msg-img'}
        width={f.w}
        height={f.h}
        className="block h-auto max-h-80 w-full rounded-xl border-2 border-ink object-contain"
      />
    );
  if (part === 'i') return null; // a preview image that isn't shown inline is just left out
  if (st === 'busy' && auto) return <Bar done={done} testid="msg-download" />; // a photo on its way in
  return (
    <button
      type="button"
      data-testid="msg-file"
      disabled={st === 'busy'}
      onClick={() => void load(true)}
      className="flex min-h-11 w-full items-center gap-2 rounded-xl border-2 border-ink bg-panel px-3 py-2 text-left text-sm"
    >
      <span aria-hidden="true">📎</span>
      <span className="min-w-0 flex-1 truncate font-semibold">{f.n}</span>
      {st === 'busy' ? (
        <span className="w-28 shrink-0">
          <Bar done={done} testid="msg-download" />
        </span>
      ) : (
        <span className="shrink-0 text-xs text-muted">{st === 'failed' ? t('chat.fileFailed') : `${kib(f.s)} · ${t('chat.download')}`}</span>
      )}
    </button>
  );
}

/**
 * A file over 25 MB, device to device: download asks first with the size; afterwards save or delete it.
 * Kept on this device (and served to the chat) for 30 days.
 */
function BigFile({ peer, mid, f, ts }: { peer: string; mid: string; f: P2pT; ts: number }) {
  const [st, setSt] = useState<P2pState>({ have: false });
  useEffect(() => {
    const up = () => void stateOf(f.id).then(setSt);
    up();
    return onP2p((id) => id === f.id && up());
  }, [f.id]);
  const busy = st.got !== undefined && !st.have && !st.err;
  const small = 'min-h-11 flex-1 rounded-xl border-2 border-ink px-3 font-semibold';
  const errKey = st.err === 'nobody' || st.err === 'timeout' ? 'chat.p2pNobody' : st.err === 'p2p_full' || st.err === 'no_space' ? 'chat.p2pFull' : 'chat.fileFailed';
  return (
    <div data-testid="msg-p2p" data-have={st.have} className="space-y-2 rounded-xl border-2 border-ink bg-panel p-2 text-sm">
      <p className="flex items-center gap-2">
        <span aria-hidden="true">📦</span>
        <span className="min-w-0 flex-1 truncate font-semibold">{f.n}</span>
        <span className="shrink-0 text-xs text-muted">{kib(f.s)}</span>
      </p>
      {busy ? (
        <p data-testid="p2p-progress" role="status">
          {Math.round(st.got! * 100)}%
        </p>
      ) : st.have ? (
        <div className="flex gap-2">
          <button type="button" data-testid="p2p-save" className={small} onClick={() => void saveBig(peer, mid, f).catch(() => {})}>
            {t('chat.download')}
          </button>
          <button type="button" data-testid="p2p-delete" className={`${small} border-magenta text-magenta-ink`} onClick={() => window.confirm(t('chat.p2pDeleteConfirm')) && void drop(f.id)}>
            {t('chat.p2pDelete')}
          </button>
        </div>
      ) : (
        <>
          <button
            type="button"
            data-testid="p2p-get"
            className={`${small} w-full`}
            onClick={() => window.confirm(`${t('chat.p2pAsk')} ${kib(f.s)}`) && void fetchBig(peer, mid, f, ts).catch(() => {})}
          >
            {t('chat.download')}
          </button>
          {st.err && (
            <p data-testid="p2p-err" className="text-magenta-ink">
              {t(errKey)}
            </p>
          )}
        </>
      )}
      <p className="text-xs text-muted">{t('chat.p2pNote')}</p>
    </div>
  );
}

/** A link preview from inside the message (never fetched here). Opening asks first, showing the real host. */
function PrevCard({ peer, mid, p }: { peer: string; mid: string; p: PrevT }) {
  return (
    <div className="space-y-1 rounded-xl border-2 border-ink bg-panel p-2" data-testid="msg-prev">
      {p.img && <Attachment peer={peer} mid={mid} part="i" f={p.img} />}
      <button type="button" data-testid="prev-open" onClick={() => openLink(p.u, (host) => window.confirm(`${t('chat.openLink')}\n\n${host}`))} className="block w-full text-left">
        {p.s && <span className="block truncate text-xs text-muted">{p.s}</span>}
        <span className="block font-bold">{p.t}</span>
        {p.d && <span className="block text-sm text-muted">{p.d}</span>}
      </button>
    </div>
  );
}

/** A YouTube, Instagram or TikTok player. The site hears nothing until the tap; then it sees this device's address. */
function Player({ e }: { e: Embed }) {
  const [on, setOn] = useState(false);
  if (!on)
    return (
      <button type="button" data-testid="embed-play" onClick={() => setOn(true)} className="block min-h-11 w-full rounded-xl border-2 border-ink bg-panel px-3 py-2 text-left">
        <span className="block font-bold">▶ {t('embed.play')} · {e.site}</span>
        <span className="block text-xs text-muted">{t('embed.note').replaceAll('{site}', e.site)}</span>
      </button>
    );
  return (
    <div className="space-y-1">
      <iframe
        title={e.site}
        data-testid="embed"
        src={e.src}
        className={`w-[75vw] max-w-full rounded-xl border-2 border-ink bg-black sm:w-80 ${e.site === 'YouTube' ? 'aspect-video' : 'aspect-[9/16]'}`}
        // No popups and no way to move this page elsewhere. `credentialless` (Chrome): the player gets no cookies from the
        // user's own visits. YouTube refuses to play without the site's address; the others don't get it.
        sandbox="allow-scripts allow-same-origin allow-presentation"
        allow="autoplay; fullscreen; encrypted-media; picture-in-picture"
        referrerPolicy={e.site === 'YouTube' ? 'strict-origin' : 'no-referrer'}
        {...{ credentialless: '' }}
      />
      <button type="button" data-testid="embed-close" onClick={() => setOn(false)} className="min-h-11 text-sm font-semibold underline">
        {t('embed.close')}
      </button>
    </div>
  );
}

function Bubble({ m, c, quote, open, onOpen, onReply }: { m: MsgT; c: ChatT; quote?: MsgT | null; open: boolean; onOpen: () => void; onReply: () => void }) {
  const { busy, err, run } = useAction();
  const me = session()?.acc ?? '';
  const name = (acc: string) => (c.room ? c.room.members[acc] : c.handle);
  const who = (acc?: string) => (!acc || acc === me ? t('group.you') : name(acc) ? `@${name(acc)}` : t('group.unknown'));
  const reacts = Object.entries(m.reacts ?? {}).reduce<Record<string, number>>((o, [, e]) => ((o[e] = (o[e] ?? 0) + 1), o), {});
  const video = m.del ? null : (embedOf(m.prev?.u ?? '') ?? embedOf(firstLink(m.text ?? '') ?? ''));
  const live = !m.del && m.mid.length === 22 && !c.broken && !c.gone && !c.blocked;
  return (
    <li className={`flex ${m.mine ? 'justify-end' : 'justify-start'}`} data-testid="msg" data-mine={m.mine} data-st={m.st}>
      <div className="max-w-[85%] space-y-1">
        {!m.del && m.file && <Attachment peer={c.peer} mid={m.mid} part="f" f={m.file} />}
        {!m.del && m.p2p && <BigFile peer={c.peer} mid={m.mid} f={m.p2p} ts={m.ts} />}
        {!m.del && m.prev && <PrevCard peer={c.peer} mid={m.mid} p={m.prev} />}
        {video && <Player e={video} />}
        <button
          type="button"
          onClick={onOpen}
          disabled={!live}
          className={`block w-full rounded-2xl border-2 border-ink px-3 py-2 text-left disabled:cursor-default ${m.mine ? 'bg-neon/25' : 'bg-chip'}`}
        >
          {c.room && !m.mine && (
            <span className="block text-xs font-bold text-magenta-ink" data-testid="msg-from">
              {who(m.from)}
            </span>
          )}
          {m.re && (
            <span className="mb-1 block truncate border-l-4 border-ink/40 pl-2 text-xs text-muted" data-testid="msg-quote">
              {quote && !quote.del ? `${who(quote.mine ? me : quote.from)}: ${gist(quote).slice(0, 80)}` : t('chat.quoteGone')}
            </span>
          )}
          {m.del ? (
            <span className="block text-sm italic text-muted" data-testid="msg-deleted">
              {t('chat.deleted')}
            </span>
          ) : (
            m.text && (
              <span className="block whitespace-pre-wrap break-words text-base" data-testid="msg-text">
                {m.text}
              </span>
            )
          )}
          <span className="mt-0.5 block text-right text-[11px] text-muted">
            {time(m.ts)}
            <Ticks m={m} />
          </span>
        </button>
        {Object.keys(reacts).length > 0 && (
          <p className={`flex gap-1 text-sm ${m.mine ? 'justify-end' : ''}`} data-testid="msg-reacts">
            {Object.entries(reacts).map(([e, n]) => (
              <span key={e} className="rounded-full border-2 border-line bg-panel px-2">
                {e}
                {n > 1 ? ` ${n}` : ''}
              </span>
            ))}
          </p>
        )}
        {open && live && (
          <div className="flex flex-wrap items-center gap-1" data-testid="msg-actions">
            {REACTIONS.map((e) => (
              <button
                key={e}
                type="button"
                aria-label={`${t('chat.react')} ${e}`}
                data-testid={`react-${e}`}
                disabled={busy}
                onClick={() => run(() => react(c.peer, m.mid, m.reacts?.[me] === e ? '' : e))}
                className={`min-h-11 min-w-11 rounded-xl border-2 ${m.reacts?.[me] === e ? 'border-ink bg-neon/40' : 'border-line'}`}
              >
                {e}
              </button>
            ))}
            <button type="button" data-testid="msg-reply" onClick={onReply} className="min-h-11 rounded-xl border-2 border-ink px-3 text-sm font-semibold">
              {t('chat.reply')}
            </button>
            {m.mine && m.st !== 'pending' && m.st !== 'failed' && (
              <button
                type="button"
                data-testid="msg-delete"
                disabled={busy}
                onClick={() => run(() => unsend(c.peer, m.mid))}
                className="min-h-11 rounded-xl border-2 border-magenta px-3 text-sm font-semibold text-magenta-ink"
              >
                {t('chat.delete')}
              </button>
            )}
            <ErrorText msg={err} />
          </div>
        )}
      </div>
    </li>
  );
}

function Members({ c }: { c: ChatT }) {
  const me = session()?.acc ?? '';
  const room = c.room!;
  const admin = room.admins.includes(me) && !c.gone;
  const [add, setAdd] = useState<string[]>([]);
  const [name, setName] = useState(c.handle);
  const { busy, err, run } = useAction();
  const navigate = useNavigate();
  return (
    <div className="space-y-3 rounded-xl border-2 border-dashed border-line p-3" data-testid="members">
      <ul className="space-y-1">
        {Object.entries(room.members).map(([acc, h]) => (
          <li key={acc} className="flex flex-wrap items-center justify-between gap-2" data-testid={`member-${h}`}>
            <span>
              @{h}
              {acc === me ? ` (${t('group.you')})` : ''}
              {room.admins.includes(acc) ? <span className="ml-1 text-xs font-bold text-magenta-ink">{t('group.admin')}</span> : null}
            </span>
            {admin && acc !== me && (
              <span className="flex gap-1">
                {!room.admins.includes(acc) && (
                  <button type="button" data-testid={`promote-${h}`} disabled={busy} onClick={() => run(() => editGroup(c.peer, { admins: [acc] }))} className="min-h-11 rounded-xl border-2 border-ink px-2 text-xs">
                    {t('group.makeAdmin')}
                  </button>
                )}
                <button type="button" data-testid={`remove-${h}`} disabled={busy} onClick={() => run(() => editGroup(c.peer, { remove: [acc] }))} className="min-h-11 rounded-xl border-2 border-magenta px-2 text-xs text-magenta-ink">
                  {t('group.remove')}
                </button>
              </span>
            )}
          </li>
        ))}
      </ul>
      {admin && (
        <>
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => (await editGroup(c.peer, { add }), setAdd([])));
            }}
          >
            <PeoplePicker picked={add} onPick={setAdd} skip={Object.keys(room.members)} />
            <Button testid="group-add-btn" type="submit" disabled={busy || !add.length}>
              {t('group.addBtn')}
            </Button>
          </form>
          <form
            className="flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => rename(c.peer, name.trim()));
            }}
          >
            <div className="flex-1">
              <Field label={t('group.name')} testid="group-rename" value={name} onChange={(e) => setName(e.target.value)} maxLength={MAX_NAME} />
            </div>
            <div className="w-28">
              <Button testid="group-rename-btn" type="submit" variant="secondary" disabled={busy || !name.trim() || name.trim() === c.handle}>
                {t('group.rename')}
              </Button>
            </div>
          </form>
        </>
      )}
      {!c.gone && (
        <Button
          testid="group-leave"
          variant="danger"
          disabled={busy}
          onClick={() => window.confirm(t('group.leaveConfirm')) && void run(async () => (await leaveGroup(c.peer), navigate('/')))}
        >
          {t('group.leave')}
        </Button>
      )}
      <ErrorText msg={err} />
    </div>
  );
}

export function Chat() {
  const { peer = '' } = useParams();
  const navigate = useNavigate();
  const load = useCallback(() => K.history(peer), [peer]);
  const [h, reload, loadErr] = useChats(load, peer);
  const rel = usePeople(peer)?.find((p) => p.acc === peer)?.rel;
  const [text, setText] = useState('');
  const [changed, setChanged] = useState<KeyChanged | null>(null);
  const [opened, setOpened] = useState<string | null>(null);
  const [replyTo, setReplyTo] = useState<MsgT | null>(null);
  const [panel, setPanel] = useState(false);
  const [file, setFile] = useState<Picked | null>(null);
  const [up, setUp] = useState<number | null>(null); // upload progress of the picked file, 0..1
  const [prev, setPrev] = useState<Preview | null>(null);
  const [offer, setOffer] = useState<string | null>(null); // a link with a query string: previewed only on a tap
  const dismissed = useRef(new Set<string>());
  const { busy, err, setErr, run } = useAction();
  useEffect(() => () => forget(), [peer]); // blob: URLs live only while this chat is open (I42)
  // Link preview: 800 ms after typing stops, for the first link, fragment stripped, never this app's own.
  const link = unfurlable(firstLink(text) ?? '');
  const prevU = prev?.u;
  useEffect(() => {
    if (prevU && prevU !== link) setPrev(null);
    setOffer(null);
    if (!link || prevU === link || dismissed.current.has(link)) return;
    if (!autoPreview(link)) return void setOffer(link);
    let live = true;
    const h = setTimeout(() => void fetchPreview(link).then((p) => live && setPrev(p)), 800);
    return () => ((live = false), clearTimeout(h));
  }, [link, prevU]);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => {
    void end.current?.scrollIntoView({ block: 'end' }); // returns a Promise in newer browsers: not a cleanup
  }, [h?.msgs.length]);
  useEffect(() => void flush(peer).catch(() => {}), [peer, rel]); // also once a request is accepted
  // Read receipts (1:1) for what arrived while this chat is on screen.
  useEffect(() => {
    if (h && document.visibilityState === 'visible') void markRead(peer);
  }, [h, peer]);

  if (loadErr) return <ErrorText msg={loadErr} />;
  if (!h) return <p>…</p>;
  const c: ChatT = h.chat;
  const doRestart = () =>
    run(
      async () => {
        setChanged(null);
        await (c.room ? rekey(peer, true, true) : restart(peer));
        reload();
      },
      (e) => (e instanceof KeyChanged ? (setChanged(e), '') : null),
    );
  const byId = new Map(h.msgs.map((m) => [m.mid, m]));
  const waiting = !c.room && rel === 'sent'; // One message until they accept
  const canSend = !c.broken && !c.gone && !c.blocked && !waiting;
  return (
    <section className="space-y-3" data-testid="chat">
      {/* flex-wrap: on a narrow screen the buttons drop below the title, so a long name never squeezes out the @handle. */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="min-w-0 max-w-full truncate text-2xl font-extrabold">
          {c.room && <span aria-hidden="true">👥 </span>}
          <span data-testid="chat-handle">{c.room ? title(c) : <Who acc={c.peer} handle={c.handle} />}</span>
        </h2>
        <div className="flex shrink-0 gap-2">
          {canSend &&
            ([false, true] as const).map((video) => (
              <button
                key={String(video)}
                data-testid={video ? 'call-video' : 'call-audio'}
                aria-label={t(video ? 'call.video' : 'call.audio')}
                onClick={() => void call(peer, video)}
                className="min-h-11 rounded-xl border-2 border-ink px-3 text-sm font-semibold"
              >
                {video ? '🎥' : '📞'}
              </button>
            ))}
          {c.room ? (
            <button data-testid="chat-members" onClick={() => setPanel(!panel)} className="min-h-11 rounded-xl border-2 border-ink px-3 text-sm font-semibold">
              {t(panel ? 'group.hide' : 'group.members')}
            </button>
          ) : (
            <button
              data-testid="chat-block"
              disabled={busy}
              onClick={() => (c.blocked || window.confirm(t('chat.blockConfirm'))) && void run(() => block(peer, !c.blocked))}
              className="min-h-11 rounded-xl border-2 border-magenta px-3 text-sm font-semibold text-magenta-ink"
            >
              {t(c.blocked ? 'chat.unblock' : 'chat.block')}
            </button>
          )}
          <button data-testid="chat-back" onClick={() => navigate('/')} className="min-h-11 rounded-xl border-2 border-ink px-3 text-sm font-semibold">
            {t('chat.back')}
          </button>
        </div>
      </div>
      {panel && c.room && <Members c={c} />}
      {!c.room && <Safety peer={peer} handle={title(c)} rev={h} />}
      {c.blocked && <Note testid="chat-blocked">{t('chat.blocked')}</Note>}
      {c.gone && <Note testid="chat-gone">{t('group.gone')}</Note>}
      {c.broken && (
        <div data-testid="chat-broken" className="space-y-2 rounded-xl border-2 border-magenta bg-magenta/10 p-3">
          <p className="text-sm text-magenta-ink">{t(c.broken === 'key_changed' ? 'chat.brokenKey' : 'chat.broken')}</p>
          <Button testid="chat-restart" variant="secondary" disabled={busy} onClick={doRestart}>
            {t('chat.restart')}
          </Button>
        </div>
      )}
      {changed && <KeyWarning k={changed} onDone={doRestart} />}
      <ul className="max-h-[60vh] space-y-2 overflow-y-auto" data-testid="msgs">
        {h.msgs.length === 0 && <Note>{t(!c.room && rel === 'none' ? 'people.first' : 'chat.noMessages')}</Note>}
        {h.msgs.map((m) => (
          <Bubble
            key={m.mid}
            m={m}
            c={c}
            quote={m.re ? (byId.get(m.re) ?? null) : undefined}
            open={opened === m.mid}
            onOpen={() => setOpened(opened === m.mid ? null : m.mid)}
            onReply={() => (setReplyTo(m), setOpened(null))}
          />
        ))}
        <div ref={end} />
      </ul>
      {waiting && <Note testid="request-waiting">{t('people.waiting').replace('{handle}', c.handle)}</Note>}
      {!c.room && rel === 'received' && !c.blocked && (
        <div data-testid="request" className="space-y-2 rounded-xl border-2 border-ink bg-neon/15 p-3">
          <p className="text-sm font-semibold">{t('people.asks').replace('{handle}', c.handle)}</p>
          <Button testid="request-accept" disabled={busy} onClick={() => void run(() => acceptRequest(peer))}>
            {t('people.accept')}
          </Button>
        </div>
      )}
      <ErrorText msg={err} />
      {replyTo && (
        <div className="flex items-center justify-between gap-2 rounded-xl border-2 border-dashed border-line px-3 py-1 text-sm" data-testid="reply-to">
          <span className="truncate">
            {t('chat.replyTo')}: {gist(replyTo).slice(0, 80)}
          </span>
          <button type="button" data-testid="reply-cancel" onClick={() => setReplyTo(null)} className="min-h-11 shrink-0 px-2 font-semibold">
            {t('chat.cancel')}
          </button>
        </div>
      )}
      {file && (
        <div className="flex items-center justify-between gap-2 rounded-xl border-2 border-dashed border-line px-3 py-1 text-sm" data-testid="file-picked">
          <span className="truncate">
            📎 {file.n} · {kib(file.bytes.length)}
          </span>
          {up !== null ? (
            <span className="w-32 shrink-0">
              <Bar done={up} testid="file-upload" />
            </span>
          ) : (
            <button type="button" data-testid="file-cancel" onClick={() => setFile(null)} className="min-h-11 shrink-0 px-2 font-semibold">
              {t('chat.cancel')}
            </button>
          )}
        </div>
      )}
      {offer && !prev && (
        <button
          type="button"
          data-testid="prev-add"
          onClick={() => void fetchPreview(offer).then((p) => (p ? setPrev(p) : setErr(t('chat.noPreview'))))}
          className="min-h-11 rounded-xl border-2 border-dashed border-line px-3 text-sm font-semibold"
        >
          {t('chat.addPreview')}
        </button>
      )}
      {prev && (
        <div className="flex items-start gap-2 rounded-xl border-2 border-dashed border-line p-2 text-sm" data-testid="prev-draft">
          {prev.img && <img src={prev.img.url} alt="" className="h-14 w-14 shrink-0 rounded-lg object-cover" />}
          <span className="min-w-0 flex-1">
            <span className="block truncate font-bold">{prev.t}</span>
            <span className="block truncate text-muted">{prev.s || prev.d}</span>
          </span>
          <button
            type="button"
            data-testid="prev-remove"
            aria-label={t('chat.removePreview')}
            onClick={() => (dismissed.current.add(prev.u), setPrev(null))}
            className="min-h-11 min-w-11 shrink-0 font-semibold"
          >
            ×
          </button>
        </div>
      )}
      <form
        className="flex items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const v = text.trim();
          if (!v && !file) return;
          const re = replyTo?.mid ?? null;
          const [fl, pv] = [file, prev?.u === link ? prev : null];
          void run(async () => {
            if (fl) setUp(0);
            const a = await attach(peer, fl, pv, setUp).finally(() => setUp(null)); // a failed upload keeps the text and the file
            setText('');
            setReplyTo(null);
            setFile(null);
            setPrev(null);
            try {
              const mid = await send(peer, v, re, a.f, a.p);
              const ty = fl && inlineType(fl.bytes);
              if (ty) keepImage(`${mid}:f`, fl.bytes, ty); // our own photo shows without a download
              if (rel !== 'friend' && !c.room) void refreshPeople().catch(() => {}); // the first message was a request, or this answered one
            } catch (e) {
              if (typeof e === 'string') {
                // refused by the worker: nothing was saved
                setText(v);
                setFile(fl);
              }
              throw e; // a network failure leaves it pending; it goes out again on the next open
            }
          });
        }}
      >
        <textarea
          data-testid="msg-input"
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={MAX_TEXT}
          rows={2}
          aria-label={t('chat.input')}
          placeholder={t('chat.input')}
          className="min-h-11 flex-1 resize-none rounded-xl border-2 border-ink/70 bg-panel px-3 py-2 text-base text-ink focus:border-ink focus:outline-none focus:ring-4 focus:ring-spray/60"
        />
        <label className={`flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-xl border-2 border-ink text-lg ${busy || !canSend ? 'opacity-50' : ''}`} title={t('chat.attach')}>
          <span aria-hidden="true">📎</span>
          <span className="sr-only">{t('chat.attach')}</span>
          <input
            data-testid="file-input"
            type="file"
            className="sr-only"
            disabled={busy || !canSend}
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (!f) return;
              // Over 25 MB: device to device, after the sender agrees to keep it here for the chat.
              if (f.size > MAX_FILE && !f.type.startsWith('image/')) {
                if (f.size > MAX_P2P) return setErr(t('chat.p2pTooBig'));
                if (window.confirm(`${t('chat.p2pSendAsk')} ${kib(f.size)}`))
                  void run(() => sendBig(peer, f), (x) => (x === 'p2p_full' || x === 'no_space' ? t('chat.p2pFull') : null));
                return;
              }
              void run(async () => setFile(await prepare(f)), (x) => (x === 'too_big' ? t('chat.fileTooBig') : null));
            }}
          />
        </label>
        <div className="w-24">
          <Button testid="msg-send" type="submit" disabled={busy || (!text.trim() && !file) || !canSend}>
            {t('chat.send')}
          </Button>
        </div>
      </form>
    </section>
  );
}
