// Everyone on this server and where you stand with each: the home screen's people list, group pickers and the
// message-request state of a 1:1. Kept in memory only (I54): never IndexedDB, localStorage or the service worker; dropped
// at log out. Search runs over this list on the device, so no query leaves it. Refreshed when something may have changed.
import { useEffect, useSyncExternalStore } from 'react';
import type { z } from 'zod';
import { post } from '../api/http.ts';
import { session, subscribe, token } from '../api/session.ts';
import { onChats } from './sync.ts';
import { OkRes } from '../../../shared/auth.ts';
import { PeopleRes } from '../../../shared/chat.ts';
import { nameIndex, nameMatches } from '../../../shared/searchKey.ts';

export type Person = z.infer<typeof PeopleRes>['people'][number] & { idx: string[] };
let list: Person[] | null = null;
let owner = ''; // the account the list belongs to
let busy: Promise<void> | null = null;
const subs = new Set<() => void>();
const set = (l: Person[] | null) => {
  list = l;
  subs.forEach((f) => f());
};
subscribe(() => {
  if (session()?.acc === owner) return;
  looked.clear();
  set(null); // logged out, or another account
});

export function refreshPeople(): Promise<void> {
  return (busy ??= (async () => {
    const acc = session()?.acc ?? '';
    last = Date.now();
    try {
      const r = await post('/api/account/dir/people', {}, PeopleRes, token());
      if (session()?.acc !== acc) return;
      owner = acc;
      set(r.people.map((p) => ({ ...p, idx: nameIndex(p.name) })));
    } finally {
      busy = null;
    }
  })());
}
/** Someone's display name, once the list has loaded (undefined before, or if they aren't in it). */
export const useName = (acc: string) => useSyncExternalStore((f) => (subs.add(f), () => void subs.delete(f)), () => list?.find((p) => p.acc === acc)?.name);
/** Does what was typed match this handle or name (without accents, in parts)? An empty box matches everything. */
export function matches(q: string, handle: string, idx?: string[]): boolean {
  const w = q.trim().replace(/^@/, '');
  return !w || handle.toLowerCase().includes(w.toLowerCase()) || (!!idx && nameMatches(w, idx));
}
export async function acceptRequest(acc: string) {
  await post('/api/account/friend/accept', { acc }, OkRes, token());
  await refreshPeople();
}

/** Can a message from `peer` have changed where we stand? Not for groups or friends; a chat from before message requests stays
 *  `none` for good, so those are looked up a few times and then left to the regular refresh. */
const looked = new Map<string, number>();
function mayChange(peer: string) {
  const rel = list?.find((p) => p.acc === peer)?.rel;
  if (!rel || rel === 'friend') return false;
  if (rel !== 'none') return true;
  const n = looked.get(peer) ?? 0;
  looked.set(peer, n + 1);
  return n < 3;
}
let recent: number[] = [];
let timer: ReturnType<typeof setTimeout> | undefined;
/** Soon, and never dropped: changes in quick succession share the last refresh. More than 6 a minute slow down to one per 20 s. */
function refreshSoon() {
  if (timer) return;
  recent = recent.filter((x) => Date.now() - x < 60_000);
  timer = setTimeout(() => {
    timer = undefined;
    recent.push(Date.now());
    void (busy ?? Promise.resolve()).then(refreshPeople).catch(() => {}); // one that already started may have missed this
  }, recent.length >= 6 ? 20_000 : 700);
}

// One timer for the whole app, however many screens show the list: every 30 s while visible, 10 s while waiting for an answer.
const shown = new Set<{ waiting?: string }>();
let last = 0;
function tick() {
  if (!shown.size || document.visibilityState !== 'visible') return;
  const often = [...shown].some((s) => s.waiting && list?.find((p) => p.acc === s.waiting)?.rel === 'sent');
  if (Date.now() - last >= (often ? 9_500 : 29_500)) void refreshPeople().catch(() => {});
}
let clock: ReturnType<typeof setInterval> | undefined;

/** The people list (null until it first loads), fresh while the caller is on screen; `waiting` for an answer looks more often. */
export function usePeople(waiting?: string): Person[] | null {
  const v = useSyncExternalStore((f) => (subs.add(f), () => void subs.delete(f)), () => list);
  useEffect(() => {
    const me = { waiting };
    shown.add(me);
    clock ??= setInterval(tick, 5_000);
    if (!list || Date.now() - last > 3_000) void refreshPeople().catch(() => {});
    const off = onChats((peers) => peers.some(mayChange) && refreshSoon());
    return () => {
      off();
      shown.delete(me);
      if (!shown.size) clock = void clearInterval(clock);
    };
  }, [waiting]);
  return v;
}
