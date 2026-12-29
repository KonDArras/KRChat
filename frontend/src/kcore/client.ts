// Main-thread side of the kcore worker. The only file that touches the Worker.
import workerUrl from './worker.ts?worker&url';
import { scriptUrl } from '../trustedTypes.ts';
import type { BootStatus, Cmd, ErrCode, Req, Res, Results } from './protocol.ts';

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, { ok: (r: Results[Cmd]) => void; err: (c: ErrCode) => void }>();

function failAll(code: ErrCode) {
  // A broken worker is dropped; the next call spawns a fresh one.
  worker?.terminate();
  worker = null;
  for (const p of pending.values()) p.err(code);
  pending.clear();
}

function getWorker(): Worker {
  if (worker) return worker;
  // Trusted Types: Worker(url) is a script-URL sink. Only the bundled worker URL passes.
  const url = scriptUrl('kc-worker', workerUrl);
  const w = new Worker(url, { type: 'module' });
  w.onmessage = (e: MessageEvent<Res>) => {
    const p = pending.get(e.data.id);
    if (!p) return;
    pending.delete(e.data.id);
    if (e.data.ok) p.ok(e.data.result);
    else p.err(e.data.code);
  };
  w.onerror = w.onmessageerror = () => failAll('internal');
  return (worker = w);
}

type Args<C extends Cmd> = Omit<Extract<Req, { cmd: C }>, 'id' | 'cmd'>;

// Rejects with the ErrCode string.
function call<C extends Cmd>(cmd: C, args: Args<C>): Promise<Results[C]> {
  return new Promise((ok, err) => {
    const id = ++seq;
    pending.set(id, { ok: ok as (r: Results[Cmd]) => void, err });
    getWorker().postMessage({ ...args, id, cmd });
  });
}

export const boot = (): Promise<Results['boot']> => call('boot', {});
export const checkpoint = async (): Promise<number> => (await call('checkpoint', {})).counter;
export const publicKeys = () => call('publicKeys', {});
/** Wipes this device's keys and state, and its P2P files: nothing of the old account is left to serve. */
export const reset = async () => {
  const r = await call('reset', {});
  await new Promise((done) => {
    const q = indexedDB.deleteDatabase('kc-p2p');
    q.onsuccess = q.onerror = q.onblocked = () => done(undefined);
  });
  return r;
};
export const createAccount = (acc: string, dev: string) => call('createAccount', { acc, dev });
export const signSession = async (nonce: string): Promise<string> => (await call('signSession', { nonce })).sig;
export const recoveryProof = (words: string) => call('recoveryProof', { words });
export const restoreAccount = (words: string, backup: string, arks: string[], acc: string, dev: string) =>
  call('restoreAccount', { words, backup, arks, acc, dev });
export type { BootStatus };
export const linkStart = () => call('linkStart', {});
export const linkLookup = async (code: string) => (await call('linkLookup', { code })).lookup;
export const linkFinish = (a: Args<'linkFinish'>) => call('linkFinish', a);
export const linkApprove = (a: Args<'linkApprove'>) => call('linkApprove', a);
export const canLink = async () => (await call('canLink', {})).can;
export const keyPackages = (n: number, lastResort: boolean) => call('keyPackages', { n, lastResort });
export const createChat = (a: Args<'createChat'>) => call('createChat', a);
export const receive = (a: Args<'receive'>) => call('receive', a);
export const sendText = (peer: string, text: string, re: string | null = null, file: Args<'send'>['file'] = null, prev: Args<'send'>['prev'] = null) =>
  call('send', { peer, text, re, file, prev });
export const fileSeal = (data: string) => call('fileSeal', { data });
export const fileOpen = async (peer: string, mid: string, part: 'f' | 'i', ct: string) => (await call('fileOpen', { peer, mid, part, ct })).data;
export const p2pStart = (s: number) => call('p2pStart', { s });
export const p2pPush = (ref: string, data: string) => call('p2pPush', { ref, data });
export const p2pSend = (ref: string, peer: string, n: string, m: string) => call('p2pSend', { ref, peer, n, m });
export const p2pVerify = (peer: string, mid: string, hashes: string, i: number | null, piece: string | null) => call('p2pVerify', { peer, mid, hashes, i, piece });
export const p2pOpen = async (peer: string, mid: string, hashes: string, i: number, header: string, piece: string) => (await call('p2pOpen', { peer, mid, hashes, i, header, piece })).data;
export const callSend = (a: Args<'callSend'>) => call('callSend', a);
export const react = (peer: string, mid: string, e: string) => call('react', { peer, mid, e });
export const unsend = (peer: string, mid: string) => call('unsend', { peer, mid });
export const rename = (peer: string, name: string) => call('rename', { peer, name });
export const read = async (peer: string) => (await call('read', { peer })).out;
export const setChat = (peer: string, a: Partial<Omit<Args<'setChat'>, 'peer'>>) => call('setChat', { peer, blocked: null, gone: null, room: null, ...a });
export const changedKeys = async (members: Args<'changedKeys'>['members']) => (await call('changedKeys', { members })).accs;
export const markSent = (peer: string, mid: string) => call('markSent', { peer, mid });
export const chats = async () => (await call('chats', {})).chats;
export const history = (peer: string) => call('history', { peer });
export const dropChat = (peer: string) => call('dropChat', { peer });
export const acceptKey = (acc: string, identityPk: string) => call('acceptKey', { acc, identityPk });
export const safety = (acc: string) => call('safety', { acc });
export const verify = (acc: string, number: string | null) => call('verify', { acc, number });
export const arcSeal = (devs: string[] | null) => call('arcSeal', { devs });
export const arcDone = (refs: string[], arks: string[], rotate = false) => call('arcDone', { refs, arks, rotate });
export const arcRestore = (items: Args<'arcRestore'>['items'], last: boolean) => call('arcRestore', { items, last });
export const hashEmails = async (emails: string[]) => (await call('hashEmails', { emails })).hashes;
