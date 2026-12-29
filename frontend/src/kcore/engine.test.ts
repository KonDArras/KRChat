/* eslint-disable @typescript-eslint/no-explicit-any -- test fakes */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { IDBFactory, IDBObjectStore } from 'fake-indexeddb';
import { createEngine, hist, INDEX, OWNER, REC, STATE_AAD, utcDay, wrapAad, type Deps, type KClient } from './engine.ts';
import { fromB64, toB64 } from '../b64.ts';
import type { Req } from './protocol.ts';
import { p2pChunks, padme, pieceLen, sealedLen } from '../../../shared/files.ts';

const subtle = globalThis.crypto.subtle;
const randomIv = () => globalThis.crypto.getRandomValues(new Uint8Array(12));
const AAD = (s: string) => new TextEncoder().encode(s);
const rnd = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const ACC = toB64(rnd(16));
const DEV = toB64(rnd(16));
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

// Fake kcore: the exported blob is K ‖ acc ‖ dev ‖ JSON(groups), so import_state proves K round-trips and the ids
// match. Groups: "ciphertext" is grp ‖ sender acc ‖ n ‖ sender dev ‖ plaintext, and each n decrypts once (like an MLS generation).
// Sealed records are id ‖ plaintext, so a record under another id fails to open.
type Groups = Record<string, { sent: number; used: number[] }>;
const enc = new TextEncoder();
class FakeClient implements KClient {
  groups: Groups = {};
  linked = false;
  epoch = 0; // archive epoch: a bundle is epoch ‖ chat ‖ day u32 ‖ plaintext
  constructor(
    readonly acc: Uint8Array,
    readonly dev: Uint8Array,
  ) {}
  export_state() {
    const k = rnd(32);
    const st = enc.encode(JSON.stringify({ g: this.groups, l: this.linked, e: this.epoch }));
    return { blob: new Uint8Array([...k, ...this.acc, ...this.dev, ...st]), take_key: () => k, free() {} };
  }
  key_package(lr: boolean) {
    return new Uint8Array([lr ? 1 : 0, ...rnd(8)]);
  }
  create_group(g: Uint8Array) {
    if (this.groups[toB64(g)]) throw new Error('bad_input');
    this.groups[toB64(g)] = { sent: 0, used: [] };
  }
  add_members(g: Uint8Array, kps: Uint8Array, devices: Uint8Array) {
    if (!this.groups[toB64(g)] || kps.length < 5 || devices.length % 192) throw new Error('bad_input');
    return { welcome: g, free() {} };
  }
  process_welcome(w: Uint8Array, g: Uint8Array, devices: Uint8Array) {
    if (!eq(w, g) || this.groups[toB64(g)] || devices.length % 192) throw new Error('policy');
    this.groups[toB64(g)] = { sent: 0, used: [] };
  }
  encrypt(g: Uint8Array, pt: Uint8Array) {
    const x = this.groups[toB64(g)];
    if (!x) throw new Error('unknown_group');
    return new Uint8Array([...g, ...this.acc, ++x.sent, ...this.dev, ...pt]);
  }
  process_message(ct: Uint8Array, grp: Uint8Array) {
    if (!eq(ct.slice(0, 16), grp)) throw new Error('policy');
    const g = toB64(ct.slice(0, 16));
    const x = this.groups[g];
    if (!x) throw new Error('unknown_group');
    const n = ct[32]!;
    if (x.used.includes(n)) throw new Error('decrypt_failed');
    x.used.push(n);
    return { group_id: ct.slice(0, 16), sender_acc: ct.slice(16, 32), sender_dev: ct.slice(33, 49), plaintext: ct.slice(49), free() {} };
  }
  drop_group(g: Uint8Array) {
    delete this.groups[toB64(g)];
  }
  members(g: Uint8Array) {
    if (!this.groups[toB64(g)]) throw new Error('unknown_group');
    return new Uint8Array(44);
  }
  arc_rotate() {
    this.epoch++;
    return this.linked ? new Uint8Array(0) : new Uint8Array([0, 0, 0, this.epoch, 7, 7, 7, 7]);
  }
  seal_bundle(chat: Uint8Array, day: number, pt: Uint8Array) {
    const d = new Uint8Array(4);
    new DataView(d.buffer).setUint32(0, day);
    return new Uint8Array([this.epoch, ...chat, ...d, ...pt]);
  }
  open_bundle(chat: Uint8Array, day: number, blob: Uint8Array) {
    const d = new Uint8Array(4);
    new DataView(d.buffer).setUint32(0, day);
    if (blob[0]! > this.epoch || !eq(blob.slice(1, 17), chat) || !eq(blob.slice(17, 21), d)) throw new Error('decrypt_failed');
    return blob.slice(21);
  }
  seal_cache(id: Uint8Array, pt: Uint8Array) {
    return new Uint8Array([...id, ...pt]);
  }
  open_cache(id: Uint8Array, blob: Uint8Array) {
    if (!eq(blob.slice(0, 16), id)) throw new Error('decrypt_failed');
    return blob.slice(16);
  }
  public_keys() {
    return { identity_pk: new Uint8Array(32).fill(1), device_pk: new Uint8Array(32).fill(2), mls_pk: new Uint8Array(32).fill(3), device_cert: new Uint8Array(64).fill(4), free() {} };
  }
  sign_session(nonce: Uint8Array) {
    if (nonce.length !== 32) throw new Error('bad_input');
    return new Uint8Array(64).fill(7);
  }
  link_approve(code: string, dev: Uint8Array) {
    if (this.linked || dev.length !== 16) throw new Error('policy');
    if (code !== LINK_CODE) throw new Error('bad_code');
    return { identity_pk: new Uint8Array(32).fill(1), msg_b: new Uint8Array(33).fill(9), sealed: new Uint8Array(84).fill(5), free() {} };
  }
  can_link() {
    return !this.linked;
  }
  free() {}
  static create_account(acc: Uint8Array, dev: Uint8Array) {
    const c = new FakeClient(acc, dev);
    let w = 'abandon '.repeat(23) + 'art';
    return {
      take_client: () => c,
      take_words: () => [w, (w = '')][0],
      backup: new Uint8Array(129).fill(5),
      backup_id: new Uint8Array(32).fill(6),
      backup_auth: new Uint8Array(32).fill(8),
      free() {},
    };
  }
  static import_state(key: Uint8Array, blob: Uint8Array, acc: Uint8Array, dev: Uint8Array): KClient {
    if (key.length !== 32 || !eq(blob.slice(0, 64), new Uint8Array([...key, ...acc, ...dev]))) throw new Error('state_corrupt');
    const c = new FakeClient(acc, dev);
    const st = JSON.parse(new TextDecoder().decode(blob.slice(64))) as { g: Groups; l: boolean; e: number };
    [c.groups, c.linked, c.epoch] = [st.g, st.l, st.e];
    return c;
  }
  static restore_account(words: string, _b: Uint8Array, arks: Uint8Array, acc: Uint8Array, dev: Uint8Array): KClient {
    if (!words.startsWith('abandon')) throw new Error('bad_code');
    const c = new FakeClient(acc, dev);
    c.epoch = arks.length ? 1 : 0; // the words open the sealed epochs
    return c;
  }
}
const LINK_CODE = 'apple banana cherry dolphin';
const linkStart = () => ({
  take_words: () => LINK_CODE,
  nameplate: 87,
  poll: new Uint8Array(16).fill(2),
  epk: new Uint8Array(32).fill(3),
  device_pk: new Uint8Array(32).fill(2),
  mls_pk: new Uint8Array(32).fill(3),
  msg_a: new Uint8Array(33).fill(4),
  finish(acc: Uint8Array, dev: Uint8Array, _i: Uint8Array, msgB: Uint8Array) {
    if (!eq(msgB, new Uint8Array(33).fill(9))) throw new Error('policy'); // the box doesn't open
    const c = new FakeClient(acc, dev);
    c.linked = true;
    return c as unknown as KClient;
  },
  free() {},
});
const linkLookup = (code: string) => {
  if (code.split(' ').length !== 4) throw new Error('bad_code');
  return 87;
};
const recoveryProof = (w: string) => {
  if (!w) throw new Error('bad_code');
  return { backup_id: new Uint8Array(32).fill(6), backup_auth: new Uint8Array(32).fill(8), free() {} };
};

const serial = () => {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    request<T>(_n: string, fn: () => Promise<T>): Promise<T> {
      const r = tail.then(fn);
      tail = r.catch(() => {});
      return r;
    },
  };
};
const unlocked = { request: <T>(_n: string, fn: () => Promise<T>) => fn() };

const randomId = () => rnd(16);
/** Fake file crypto: ct = key ‖ data ‖ zeros, as long as kcore's (its real chunked AEAD: crates/kcore/tests/file.rs). */
const sealFile = (data: Uint8Array) => {
  const key = rnd(32);
  const ct = new Uint8Array(sealedLen(data.length));
  ct.set(key);
  ct.set(data, 32);
  return { take_ct: () => ct, take_key: () => key, free() {} };
};
const openFile = (key: Uint8Array, ct: Uint8Array) => {
  if (key.length !== 32 || !eq(ct.slice(0, 32), key)) throw new Error('decrypt_failed');
  return ct.slice(32);
};
const make = (idb: IDBFactory, locks: Deps['locks'] = serial()) =>
  createEngine({ idb, subtle, randomIv, randomId, locks, Client: FakeClient as unknown as Deps['Client'], recoveryProof, linkStart, linkLookup, sealFile, openFile, fileSealer, openPiece, sha256, safetyNumber });
// Fake P2P sealing: piece i is [i, ...pt], piece 0 behind a 20-byte header; real SHA-256 (tests may hash).
const HDR = new Uint8Array([1, ...new Array(19).fill(9)]);
const fileSealer = (len: number) => {
  let i = 0;
  const n = p2pChunks(len);
  return {
    key: () => new Uint8Array(32).fill(5),
    chunks: () => n,
    push: (pt: Uint8Array) => {
      if (i >= n) throw new Error('bad_input');
      const p = new Uint8Array([i++ & 255, ...pt]);
      return i === 1 ? new Uint8Array([...HDR, ...p]) : p;
    },
    free() {},
  };
};
const openPiece = (_k: Uint8Array, h: Uint8Array, i: number, n: number, piece: Uint8Array) => {
  const p = i === 0 ? piece.slice(20) : piece;
  if (i >= n || p[0] !== (i & 255) || (i === 0 && !eq(piece.slice(0, 20), h))) throw new Error('decrypt_failed');
  return new Uint8Array([...p.slice(1), ...new Array(8).fill(0)]); // padded
};
/** Not SHA-256: a stand-in that changes with every byte and position (the real one is tested in kcore). */
const sha256 = (b: Uint8Array) => {
  const h = new Uint8Array(32);
  b.forEach((x, i) => (h[i % 32] = (h[i % 32]! * 31 + x + i) & 255));
  h[0] = (h[0]! + b.length) & 255;
  return h;
};
/** Not the real safety number (kcore tests that): symmetric in the two sides, 60 digits, changes with every byte. */
const safetyNumber = (aa: Uint8Array, ka: Uint8Array, ab: Uint8Array, kb: Uint8Array) => {
  const [x, y] = toB64(aa) < toB64(ab) ? [[aa, ka], [ab, kb]] : [[ab, kb], [aa, ka]];
  const h = sha256(new Uint8Array([...x[0]!, ...x[1]!, ...y[0]!, ...y[1]!]));
  return [...h, ...h].slice(0, 60).map((v) => v % 10).join('');
};
const create = (id = 1): Req => ({ id, cmd: 'createAccount', acc: ACC, dev: DEV });
const withAccount = async (idb = new IDBFactory()) => {
  expect(await make(idb).handle(create())).toMatchObject({ ok: true });
  return idb;
};

async function tx<T>(idb: IDBFactory, mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>[] | IDBRequest<T>) {
  const db = await new Promise<IDBDatabase>((res) => {
    const r = idb.open('karachat', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
  });
  const reqs = [f(db.transaction('kv', mode).objectStore('kv'))].flat();
  await new Promise((res) => (reqs[reqs.length - 1].transaction!.oncomplete = res));
  db.close();
  return reqs.map((r) => r.result);
}
const raw = async (idb: IDBFactory, k: string) => (await tx(idb, 'readonly', (s) => s.get(k)))[0] as any;

afterEach(() => vi.restoreAllMocks());

describe('boot and account', () => {
  it('fresh boot is no_account; createAccount persists; next engine boots ready with the ids', async () => {
    const idb = new IDBFactory();
    expect(await make(idb).handle({ id: 1, cmd: 'boot' })).toEqual({ id: 1, ok: true, result: { status: 'no_account' } });
    expect(await raw(idb, REC)).toBeUndefined();
    const r = await make(idb).handle(create(2));
    expect(r).toMatchObject({ ok: true, result: { acc: ACC, dev: DEV, words: expect.stringMatching(/^abandon/), backup: { data: expect.any(String) } } });
    expect(await make(idb).handle({ id: 3, cmd: 'boot' })).toEqual({ id: 3, ok: true, result: { status: 'ready', acc: ACC, dev: DEV } });
    expect((await raw(idb, 'wrapKey')).extractable).toBe(false);
  });

  it('a new account after reset drops records an earlier account left', async () => {
    const idb = new IDBFactory();
    await tx(idb, 'readwrite', (st) => [st.put(new Uint8Array([1, 2, 3]), INDEX), st.put(new Uint8Array([4, 5]), hist(ACC))]);
    const e = make(idb);
    expect(await e.handle({ id: 1, cmd: 'reset' })).toMatchObject({ ok: true });
    expect(await e.handle(create(2))).toMatchObject({ ok: true });
    expect(await e.handle({ id: 3, cmd: 'keyPackages', n: 1, lastResort: false })).toMatchObject({ ok: true }); // opens the index
  });

  it('an account already stuck with another account records heals: they start empty', async () => {
    const idb = new IDBFactory();
    await withAccount(idb);
    await tx(idb, 'readwrite', (st) => [st.put(new Uint8Array([1, 2, 3]), INDEX), st.put(new Uint8Array([4, 5]), hist(ACC))]);
    const e = make(idb);
    expect(await e.handle({ id: 1, cmd: 'keyPackages', n: 1, lastResort: false })).toMatchObject({ ok: true });
    expect(await e.handle({ id: 2, cmd: 'chats' })).toMatchObject({ ok: true, result: { chats: [] } });
  });

  it('this account own index that does not open is never wiped: it fails (I27 pins kept)', async () => {
    const idb = new IDBFactory();
    await withAccount(idb);
    await tx(idb, 'readwrite', (st) => [st.put(new Uint8Array([1, 2, 3]), INDEX), st.put(fromB64(ACC), OWNER)]);
    expect(await make(idb).handle({ id: 1, cmd: 'chats' })).toMatchObject({ ok: false, code: 'internal' });
    expect(await raw(idb, INDEX)).toEqual(new Uint8Array([1, 2, 3]));
  });

  it('the step-2 "state" record is deleted on boot and is never a failed restore', async () => {
    const idb = new IDBFactory();
    await tx(idb, 'readwrite', (s) => s.put({ v: 1, counter: 4, iv: new Uint8Array(12), wrappedKey: new Uint8Array(48), blob: new Uint8Array(9) }, 'state'));
    expect(await make(idb).handle({ id: 1, cmd: 'boot' })).toEqual({ id: 1, ok: true, result: { status: 'no_account' } });
    expect(await raw(idb, 'state')).toBeUndefined();
    await withAccount(idb);
    await tx(idb, 'readwrite', (s) => s.put({ junk: 1 }, 'state'));
    expect(await make(idb).handle({ id: 2, cmd: 'boot' })).toMatchObject({ result: { status: 'ready' } });
    expect(await raw(idb, 'state')).toBeUndefined();
  });

  it('createAccount on an existing account -> account_exists, state untouched', async () => {
    const idb = await withAccount();
    const before = await raw(idb, REC);
    expect(await make(idb).handle(create(2))).toEqual({ id: 2, ok: false, code: 'account_exists' });
    expect(await make(idb).handle({ id: 3, cmd: 'restoreAccount', words: 'abandon x', backup: 'AA', arks: [], acc: ACC, dev: DEV })).toEqual({ id: 3, ok: false, code: 'account_exists' });
    expect(await raw(idb, REC)).toEqual(before);
  });

  it('commands needing an account say no_account', async () => {
    const e = make(new IDBFactory());
    expect(await e.handle({ id: 1, cmd: 'publicKeys' })).toEqual({ id: 1, ok: false, code: 'no_account' });
    expect(await e.handle({ id: 2, cmd: 'signSession', nonce: toB64(rnd(32)) })).toEqual({ id: 2, ok: false, code: 'no_account' });
  });

  it('signSession, publicKeys and recoveryProof are read-only (counter unchanged)', async () => {
    const idb = await withAccount();
    const e = make(idb);
    expect(await e.handle({ id: 1, cmd: 'signSession', nonce: toB64(rnd(32)) })).toMatchObject({ ok: true, result: { sig: expect.any(String) } });
    expect(await e.handle({ id: 2, cmd: 'publicKeys' })).toMatchObject({ ok: true, result: { acc: ACC, pub: { deviceCert: expect.any(String) } } });
    expect(await e.handle({ id: 3, cmd: 'recoveryProof', words: 'abandon' })).toMatchObject({ ok: true, result: { backupId: expect.any(String) } });
    expect((await raw(idb, REC)).counter).toBe(1);
  });

  it('kcore codes pass through: bad_code from restoreAccount and recoveryProof', async () => {
    const e = make(new IDBFactory());
    expect(await e.handle({ id: 1, cmd: 'restoreAccount', words: 'zoo', backup: 'AA', arks: [], acc: ACC, dev: DEV })).toEqual({ id: 1, ok: false, code: 'bad_code' });
    expect(await e.handle({ id: 2, cmd: 'restoreAccount', words: 'abandon', backup: 'AA', arks: [], acc: ACC, dev: DEV })).toMatchObject({ ok: true, result: { acc: ACC } });
  });
});

describe('persist before reply (I19)', () => {
  it('createAccount whose write aborts -> persist_failed, no words in the reply, nothing stored', async () => {
    const idb = new IDBFactory();
    const put = IDBObjectStore.prototype.put;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (this: IDBObjectStore, ...a) {
      const r = put.apply(this, a);
      this.transaction.abort();
      return r;
    });
    expect(await make(idb).handle(create())).toEqual({ id: 1, ok: false, code: 'persist_failed' });
    vi.restoreAllMocks();
    expect(await raw(idb, REC)).toBeUndefined();
  });

  it('checkpoint abort -> persist_failed and stored state unchanged', async () => {
    const idb = await withAccount();
    const e = make(idb);
    const before = await raw(idb, REC);
    const put = IDBObjectStore.prototype.put;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (this: IDBObjectStore, ...a) {
      const r = put.apply(this, a);
      this.transaction.abort();
      return r;
    });
    expect(await e.handle({ id: 2, cmd: 'checkpoint' })).toEqual({ id: 2, ok: false, code: 'persist_failed' });
    vi.restoreAllMocks();
    expect(await raw(idb, REC)).toEqual(before);
  });
});

describe('restore failures (I3)', () => {
  it('wrap AAD bound to acc: the same K rewrapped with a swapped acc -> restore_failed', async () => {
    const idb = await withAccount();
    const wk = await raw(idb, 'wrapKey');
    const st = await raw(idb, REC);
    const { fromB64 } = await import('../b64.ts');
    const K = await subtle.decrypt({ name: 'AES-GCM', iv: st.iv, additionalData: wrapAad(fromB64(ACC), fromB64(DEV)) }, wk, st.wrappedKey);
    const other = rnd(16);
    const swapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: st.iv, additionalData: wrapAad(other, fromB64(DEV)) }, wk, K));
    await tx(idb, 'readwrite', (s) => s.put({ ...st, wrappedKey: swapped }, REC));
    expect(await make(idb).handle({ id: 2, cmd: 'boot' })).toEqual({ id: 2, ok: true, result: { status: 'restore_failed' } });
    // and the record's acc field swapped to match that AAD still fails (the blob is bound to the real ids)
    await tx(idb, 'readwrite', (s) => s.put({ ...st, wrappedKey: swapped, acc: toB64(other) }, REC));
    expect(await make(idb).handle({ id: 3, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
  });

  it('a label-only AAD (no ids) -> restore_failed', async () => {
    const idb = await withAccount();
    const wk = await raw(idb, 'wrapKey');
    const st = await raw(idb, REC);
    const k = rnd(32);
    const labelOnly = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: st.iv, additionalData: STATE_AAD }, wk, k));
    await tx(idb, 'readwrite', (s) => s.put({ ...st, wrappedKey: labelOnly }, REC));
    expect(await make(idb).handle({ id: 2, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
    const wrongAad = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: st.iv, additionalData: AAD('gid') }, wk, k));
    await tx(idb, 'readwrite', (s) => s.put({ ...st, wrappedKey: wrongAad }, REC));
    expect(await make(idb).handle({ id: 3, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
  });

  it('extractable wrapKey -> restore_failed, sticky, state untouched', async () => {
    const idb = await withAccount();
    const st = await raw(idb, REC);
    const ext = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    await tx(idb, 'readwrite', (s) => s.put(ext, 'wrapKey'));
    const e = make(idb);
    expect(await e.handle({ id: 2, cmd: 'boot' })).toMatchObject({ ok: true, result: { status: 'restore_failed' } });
    expect(await e.handle({ id: 3, cmd: 'checkpoint' })).toEqual({ id: 3, ok: false, code: 'restore_failed' });
    expect(await raw(idb, REC)).toEqual(st);
  });

  it('missing wrapKey with state -> restore_failed, no new key, state byte-identical', async () => {
    const idb = await withAccount();
    const st = await raw(idb, REC);
    await tx(idb, 'readwrite', (s) => s.delete('wrapKey') as IDBRequest<undefined>);
    const e = make(idb);
    expect(await e.handle({ id: 2, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
    expect(await e.handle({ id: 3, cmd: 'checkpoint' })).toEqual({ id: 3, ok: false, code: 'restore_failed' });
    expect(await raw(idb, 'wrapKey')).toBeUndefined();
    expect(await raw(idb, REC)).toEqual(st);
  });

  it('reset clears the sticky failure and the stored state; restoreAccount then works', async () => {
    const idb = await withAccount();
    await tx(idb, 'readwrite', (s) => s.delete('wrapKey') as IDBRequest<undefined>);
    const e = make(idb);
    expect(await e.handle({ id: 1, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
    expect(await e.handle({ id: 2, cmd: 'reset' })).toEqual({ id: 2, ok: true, result: { done: true } });
    expect(await raw(idb, REC)).toBeUndefined();
    expect(await e.handle({ id: 3, cmd: 'boot' })).toEqual({ id: 3, ok: true, result: { status: 'no_account' } });
    expect(await e.handle({ id: 4, cmd: 'restoreAccount', words: 'abandon', backup: 'AA', arks: [], acc: ACC, dev: DEV })).toMatchObject({ ok: true });
    expect(await e.handle({ id: 5, cmd: 'boot' })).toMatchObject({ result: { status: 'ready' } });
  });
});

describe('wrap hardening (I3)', () => {
  it('every write uses a fresh 12-byte iv', async () => {
    const idb = await withAccount();
    const e = make(idb);
    await e.handle({ id: 1, cmd: 'checkpoint' });
    const a = await raw(idb, REC);
    await e.handle({ id: 2, cmd: 'checkpoint' });
    const b = await raw(idb, REC);
    expect(a.iv).toHaveLength(12);
    expect(a.iv.join()).not.toBe(b.iv.join());
  });

  it('an AES-128 wrapKey is refused when state exists, replaced when there is none', async () => {
    const idb = await withAccount();
    const st = await raw(idb, REC);
    const weak = await subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt', 'decrypt']);
    await tx(idb, 'readwrite', (s) => s.put(weak, 'wrapKey'));
    expect(await make(idb).handle({ id: 2, cmd: 'boot' })).toMatchObject({ result: { status: 'restore_failed' } });
    expect(await raw(idb, REC)).toEqual(st);

    const idb2 = new IDBFactory();
    await tx(idb2, 'readwrite', (s) => s.put(weak, 'wrapKey'));
    expect(await make(idb2).handle(create(3))).toMatchObject({ ok: true });
    expect((await raw(idb2, 'wrapKey')).algorithm.length).toBe(256);
  });
});

describe('idb connection', () => {
  it('reopens once when the connection was closed under us', async () => {
    const real = new IDBFactory();
    const dbs: IDBDatabase[] = [];
    const idb = {
      open: (...a: Parameters<IDBFactory['open']>) => {
        const r = real.open(...a);
        r.addEventListener('success', () => dbs.push(r.result));
        return r;
      },
    } as unknown as IDBFactory;
    const e = make(idb);
    expect(await e.handle(create())).toMatchObject({ ok: true });
    dbs[0].close(); // simulates the browser dropping the connection
    expect(await e.handle({ id: 2, cmd: 'checkpoint' })).toEqual({ id: 2, ok: true, result: { counter: 2 } });
    expect(dbs).toHaveLength(2);
  });
});

describe('wasm object lifetime', () => {
  it('take_key throwing still frees the export and the client', async () => {
    const free = vi.fn();
    const clientFree = vi.fn();
    class Bad extends FakeClient {
      override export_state() {
        return { blob: new Uint8Array(1), take_key: () => { throw new Error('boom'); }, free };
      }
      override free = clientFree;
      static override create_account(acc: Uint8Array, dev: Uint8Array) {
        return { ...FakeClient.create_account(acc, dev), take_client: () => new Bad(acc, dev) };
      }
    }
    const e = createEngine({ idb: new IDBFactory(), subtle, randomIv, randomId, locks: serial(), Client: Bad as unknown as Deps['Client'], recoveryProof, linkStart, linkLookup, sealFile, openFile, fileSealer, openPiece, sha256, safetyNumber });
    expect(await e.handle(create())).toEqual({ id: 1, ok: false, code: 'internal' });
    expect(free).toHaveBeenCalledTimes(1);
    expect(clientFree).toHaveBeenCalledTimes(1);
  });
});

describe('counter (I19)', () => {
  it('without a lock, concurrent commands lose the race: one stale_state', async () => {
    const e = make(await withAccount(), unlocked);
    const rs = await Promise.all([e.handle({ id: 1, cmd: 'checkpoint' }), e.handle({ id: 2, cmd: 'checkpoint' })]);
    expect(rs.filter((r) => !r.ok && r.code === 'stale_state')).toHaveLength(1);
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
  });

  it('with a real mutex, N commands give counters 2..N+1', async () => {
    const idb = await withAccount();
    const e = make(idb);
    const rs = await Promise.all(Array.from({ length: 10 }, (_, i) => e.handle({ id: i, cmd: 'checkpoint' })));
    expect(rs.map((r) => (r.ok ? (r.result as { counter: number }).counter : -1))).toEqual([2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    expect((await raw(idb, REC)).counter).toBe(11);
  });
});

// ---- second device (I37) ----
describe('device link', () => {
  const reply = { acc: ACC, dev: DEV, identityPk: B(32), msgB: B(33), sealed: B(84) };
  it('the new device starts with no account, finishes into a device that can not approve links', async () => {
    const e = make(new IDBFactory());
    expect(await e.handle({ id: 1, cmd: 'linkFinish', ...reply })).toMatchObject({ ok: false, code: 'bad_input' }); // no link started
    const s = ok<{ code: string; lookup: number }>(await e.handle({ id: 2, cmd: 'linkStart' }));
    expect([s.code, s.lookup]).toEqual([LINK_CODE, 87]);
    expect(await e.handle({ id: 3, cmd: 'linkFinish', ...reply, msgB: toB64(new Uint8Array(33).fill(1)) })).toMatchObject({ ok: false, code: 'policy' });
    // the keys are gone after one try: a forged reply can't be retried against them
    expect(await e.handle({ id: 4, cmd: 'linkFinish', ...reply })).toMatchObject({ ok: false, code: 'bad_input' });
    ok(await e.handle({ id: 5, cmd: 'linkStart' }));
    expect(ok<{ acc: string }>(await e.handle({ id: 6, cmd: 'linkFinish', ...reply })).acc).toBe(ACC);
    expect(ok<{ status: string }>(await e.handle({ id: 7, cmd: 'boot' })).status).toBe('ready');
    expect(ok<{ can: boolean }>(await e.handle({ id: 8, cmd: 'canLink' })).can).toBe(false);
    expect(await e.handle({ id: 9, cmd: 'linkStart' })).toMatchObject({ ok: false, code: 'account_exists' });
  });

  it('a re-link keeps only the same account TOFU pins: stale chats and histories go (I27)', async () => {
    const idb = new IDBFactory();
    const old = { v: 1, pins: { [ACC]: B(32) }, ver: { [ACC]: B(32) }, seen: ['x'], chats: { [ACC]: { grp: 'g' } }, arc: { arks: ['a'], dirty: [], restored: true } };
    const sealed = (v: unknown) => new Uint8Array([...new Uint8Array(16), ...new TextEncoder().encode(JSON.stringify(v))]);
    await tx(idb, 'readwrite', (st) => [st.put(sealed(old), INDEX), st.put(new Uint8Array([1]), hist(ACC))]);
    const e = make(idb);
    ok(await e.handle({ id: 1, cmd: 'linkStart' }));
    ok(await e.handle({ id: 2, cmd: 'linkFinish', ...reply }));
    expect(JSON.parse(new TextDecoder().decode((await raw(idb, INDEX)).slice(16)))).toEqual({ v: 1, pins: old.pins, ver: old.ver, seen: [], chats: {} });
    expect(await raw(idb, hist(ACC))).toBeUndefined();
  });

  it('the old device approves with words (no cert in clear: only msgB and the box), and looks words up without state', async () => {
    const e = make(await withAccount());
    expect(ok<{ can: boolean }>(await e.handle({ id: 1, cmd: 'canLink' })).can).toBe(true);
    const offer = { dev: toB64(rnd(16)), epk: B(32), devicePk: B(32), mlsPk: B(32), msgA: B(33) };
    expect(await e.handle({ id: 2, cmd: 'linkApprove', code: 'WRONG', ...offer })).toMatchObject({ ok: false, code: 'bad_code' });
    expect(Object.keys(ok<object>(await e.handle({ id: 3, cmd: 'linkApprove', code: LINK_CODE, ...offer }))).sort()).toEqual(['identityPk', 'msgB', 'sealed']);
    expect(ok<{ lookup: number }>(await make(new IDBFactory()).handle({ id: 4, cmd: 'linkLookup', code: LINK_CODE })).lookup).toBe(87);
    expect(await e.handle({ id: 5, cmd: 'linkLookup', code: 'short' })).toMatchObject({ ok: false, code: 'bad_code' });
  });
});

// ---- chats (I27, I29, I30) ----
const B = (n: number) => toB64(new Uint8Array(n).fill(9));
const profile = (acc: string, identityPk = B(32)) => ({
  acc,
  handle: `h${acc.slice(0, 5).toLowerCase().replace(/[^a-z0-9]/g, 'x')}`,
  identityPk,
  devices: [{ dev: toB64(rnd(16)), devicePk: B(32), mlsPk: B(32), deviceCert: B(64) }],
});
const OWN = toB64(new Uint8Array(32).fill(1)); // FakeClient.public_keys().identity_pk
const ok = <T,>(r: Res) => {
  if (!r.ok) throw new Error(`not ok: ${r.code}`);
  return r.result as T;
};
type Res = Awaited<ReturnType<ReturnType<typeof make>['handle']>>;
let seq = 100;
const id13 = () => String(Date.now()).padStart(13, '0') + toB64(rnd(6));

/** Two accounts, each with its own IndexedDB; A starts a chat with B and B joins from the Welcome. */
async function twoPeople() {
  const PEER = toB64(rnd(16));
  const PDEV = toB64(rnd(16));
  const ia = await withAccount();
  const ib = new IDBFactory();
  expect(await make(ib).handle({ id: 1, cmd: 'createAccount', acc: PEER, dev: PDEV })).toMatchObject({ ok: true });
  const a = make(ia);
  const b = make(ib);
  const pa = { ...profile(ACC, OWN), devices: [{ dev: DEV, devicePk: B(32), mlsPk: B(32), deviceCert: B(64) }] };
  const pb = { ...profile(PEER, OWN), devices: [{ dev: PDEV, devicePk: B(32), mlsPk: B(32), deviceCert: B(64) }] };
  const grp = toB64(rnd(16));
  const members = [pa, pb];
  const c = ok<{ welcome: string }>(await a.handle({ id: seq++, cmd: 'createChat', grp, members, kps: [{ acc: PEER, dev: PDEV, kp: B(9) }], room: null }));
  const w = { id: id13(), grp, kind: 'welcome' as const, ct: c.welcome };
  ok(await b.handle({ id: seq++, cmd: 'receive', items: [w], dirs: { [grp]: { members } } }));
  return { a, b, ia, ib, grp, members, PEER, pa, pb };
}
const item = (grp: string, ct: string) => ({ id: id13(), grp, kind: 'app' as const, ct });

describe('chats', () => {
  it('a message goes A -> B, lands in history and the chat list, and markSent clears the pending copy', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const out = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'hi 👋', re: null, file: null, prev: null }));
    let h = ok<{ msgs: { st: string }[]; pending: unknown[] }>(await a.handle({ id: seq++, cmd: 'history', peer: PEER }));
    expect([h.msgs[0]!.st, h.pending.length]).toEqual(['pending', 1]);
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: out.mid }));
    h = ok(await a.handle({ id: seq++, cmd: 'history', peer: PEER }));
    expect([h.msgs[0]!.st, h.pending.length]).toEqual(['sent', 0]);

    const r = ok<{ acks: string[]; changed: string[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, out.ct)], dirs: {} }));
    expect(r.changed).toEqual([ACC]);
    const hb = ok<{ msgs: { text: string; mine: boolean }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs.map((m) => [m.text, m.mine])).toEqual([['hi 👋', false]]);
    const list = ok<{ chats: { peer: string; last: string; broken?: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' }));
    expect(list.chats).toMatchObject([{ peer: ACC, last: 'hi 👋' }]);
    expect(list.chats[0]!.broken).toBeUndefined();
  });

  it('I29: a redelivered mailbox id is acked again and skipped, never shown twice or marked broken', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const it1 = item(grp, ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'once', re: null, file: null, prev: null })).ct);
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [it1], dirs: {} }));
    const again = ok<{ acks: string[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [it1], dirs: {} }));
    expect(again.acks).toEqual([it1.id]);
    expect(ok<{ msgs: unknown[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs).toHaveLength(1);
    expect(ok<{ chats: { broken?: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' })).chats[0]!.broken).toBeUndefined();
  });

  it('I29: if the history write aborts, nothing is saved and nothing is acked; the retry delivers', async () => {
    const { a, b, ib, grp, PEER } = await twoPeople();
    const it1 = item(grp, ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'kept', re: null, file: null, prev: null })).ct);
    const before = await raw(ib, REC);
    const put = IDBObjectStore.prototype.put;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (this: IDBObjectStore, ...args) {
      const r = put.apply(this, args);
      if (String(args[1]).startsWith('kc-h:')) this.transaction.abort();
      return r;
    });
    expect(await b.handle({ id: seq++, cmd: 'receive', items: [it1], dirs: {} })).toMatchObject({ ok: false, code: 'persist_failed' });
    vi.restoreAllMocks();
    expect(await raw(ib, REC)).toEqual(before); // the MLS state did not move on without the history
    const r = ok<{ acks: string[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [it1], dirs: {} }));
    expect(r.acks).toEqual([it1.id]);
    expect(ok<{ msgs: { text: string }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs.map((m) => m.text)).toEqual(['kept']);
  });

  it('an undecryptable message marks the chat broken and is acked; send then refuses', async () => {
    const { b, grp } = await twoPeople();
    const bad = item(grp, toB64(new Uint8Array([...fromB64(grp), ...rnd(16), 1, 2, 3])));
    const r = ok<{ acks: string[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [bad, { ...bad, id: id13() }], dirs: {} }));
    expect(r.acks).toHaveLength(2);
    expect(ok<{ chats: { broken?: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' })).chats[0]!.broken).toBe('failed');
    expect(await b.handle({ id: seq++, cmd: 'send', peer: ACC, text: 'x', re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'broken' });
  });

  it('a restart keeps the history and encrypts pending messages again for the new group', async () => {
    const { a, b, members, PEER } = await twoPeople();
    ok(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'lost in the old group', re: null, file: null, prev: null }));
    const grp2 = toB64(rnd(16));
    const c = ok<{ welcome: string; resend: { grp: string; mid: string }[] }>(
      await a.handle({ id: seq++, cmd: 'createChat', grp: grp2, members, kps: [{ acc: PEER, dev: members[1]!.devices[0]!.dev, kp: B(9) }], room: null }),
    );
    expect(c.resend.map((x) => x.grp)).toEqual([grp2]);
    const w = { id: id13(), grp: grp2, kind: 'welcome' as const, ct: c.welcome };
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [w, item(grp2, (c.resend[0] as unknown as { ct: string }).ct)], dirs: { [grp2]: { members } } }));
    expect(ok<{ msgs: { text: string }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs.map((m) => m.text)).toEqual(['lost in the old group']);
    expect(ok<{ chat: { grp: string } }>(await a.handle({ id: seq++, cmd: 'history', peer: PEER })).chat.grp).toBe(grp2);
  });

  it('I27: a changed identity key blocks a new chat until accepted; a Welcome with one marks the chat', async () => {
    const { a, b, members, PEER, pb, pa } = await twoPeople();
    const moved = [pa, { ...pb, identityPk: B(32).replace(/^./, 'A') }];
    const kps = [{ acc: PEER, dev: pb.devices[0]!.dev, kp: B(9) }];
    expect(await a.handle({ id: seq++, cmd: 'createChat', grp: toB64(rnd(16)), members: moved, kps, room: null })).toMatchObject({ ok: false, code: 'key_changed' });
    // Our own identity key must be ours too.
    const fakeSelf = [{ ...pa, identityPk: B(32) }, pb];
    expect(await a.handle({ id: seq++, cmd: 'createChat', grp: toB64(rnd(16)), members: fakeSelf, kps, room: null })).toMatchObject({ ok: false, code: 'key_changed' });
    const g = toB64(rnd(16));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [{ id: id13(), grp: g, kind: 'welcome', ct: g }], dirs: { [g]: { members: [{ ...pa, identityPk: B(32) }, pb] } } }));
    expect(ok<{ chats: { broken?: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' })).chats[0]!.broken).toBe('key_changed');
    ok(await a.handle({ id: seq++, cmd: 'acceptKey', acc: PEER, identityPk: moved[1]!.identityPk }));
    expect(await a.handle({ id: seq++, cmd: 'createChat', grp: toB64(rnd(16)), members: moved, kps, room: null })).toMatchObject({ ok: true });
    void members;
  });

  it('I51: both sides see one safety number; verified holds only for the key that was compared', async () => {
    const { a, b, PEER, pb, pa } = await twoPeople();
    type S = { number: string; verified: boolean; was: boolean };
    const sa = ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }));
    expect(sa).toMatchObject({ verified: false, was: false });
    expect(sa.number).toMatch(/^[0-9]{60}$/);
    expect(ok<S>(await b.handle({ id: seq++, cmd: 'safety', acc: ACC })).number).toBe(sa.number);
    // Unknown account (no pin) and our own account are refused.
    expect(await a.handle({ id: seq++, cmd: 'safety', acc: toB64(rnd(16)) })).toMatchObject({ ok: false, code: 'bad_input' });
    expect(await a.handle({ id: seq++, cmd: 'safety', acc: ACC })).toMatchObject({ ok: false, code: 'bad_input' });
    ok(await a.handle({ id: seq++, cmd: 'verify', acc: PEER, number: null })); // unmarking an unmarked contact is harmless
    expect(ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }))).toMatchObject({ verified: false, was: false });
    // Marking needs the digits that were shown.
    const wrong = sa.number.replace(/^./, (c) => String((+c + 1) % 10));
    expect(await a.handle({ id: seq++, cmd: 'verify', acc: PEER, number: wrong })).toMatchObject({ ok: false, code: 'key_changed' });
    ok(await a.handle({ id: seq++, cmd: 'verify', acc: PEER, number: sa.number }));
    expect(ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }))).toMatchObject({ verified: true, was: false });
    // A key the server swaps in is refused (I27) and leaves the pin and the mark alone.
    const swapped = [pa, { ...pb, identityPk: B(32).replace(/^./, 'B') }];
    const kps = [{ acc: PEER, dev: pb.devices[0]!.dev, kp: B(9) }];
    expect(await a.handle({ id: seq++, cmd: 'createChat', grp: toB64(rnd(16)), members: swapped, kps, room: null })).toMatchObject({ ok: false, code: 'key_changed' });
    expect(ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }))).toMatchObject({ number: sa.number, verified: true });
    // A new key, once accepted, is not verified, and the user is told an older key was.
    const moved = B(32).replace(/^./, 'A');
    ok(await a.handle({ id: seq++, cmd: 'acceptKey', acc: PEER, identityPk: moved }));
    const after = ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }));
    expect(after).toMatchObject({ verified: false, was: true });
    expect(after.number).not.toBe(sa.number);
    ok(await a.handle({ id: seq++, cmd: 'verify', acc: PEER, number: after.number }));
    ok(await a.handle({ id: seq++, cmd: 'verify', acc: PEER, number: null }));
    expect(ok<S>(await a.handle({ id: seq++, cmd: 'safety', acc: PEER }))).toMatchObject({ verified: false, was: false });
  });

  it('I29: a row whose chat record does not open marks that chat broken and the batch is still saved and acked', async () => {
    const { a, b, ib, grp, PEER } = await twoPeople();
    const out = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file: null, prev: null }));
    await tx(ib, 'readwrite', (s) => s.put(new Uint8Array(40), hist(ACC))); // a record that fails to open
    const r = ok<{ acks: string[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, out.ct)], dirs: {} }));
    expect(r.acks).toHaveLength(1);
    expect(ok<{ chats: { broken?: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' })).chats[0]!.broken).toBe('failed');
  });

  it('send refuses JSON over 12,288 bytes (I6) and unknown chats', async () => {
    const { a, PEER } = await twoPeople();
    expect(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: '\u0001'.repeat(4000), re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'too_long' });
    expect(await a.handle({ id: seq++, cmd: 'send', peer: toB64(rnd(16)), text: 'x', re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'no_chat' });
  });

  it('I30: chat records are sealed per chat; dropChat deletes the record', async () => {
    const { a, ia, PEER } = await twoPeople();
    ok(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'sealed', re: null, file: null, prev: null }));
    const rec = (await raw(ia, hist(PEER))) as Uint8Array;
    expect(toB64(rec.slice(0, 16))).toBe(PEER); // the fake seals under the chat id
    expect(await raw(ia, INDEX)).toBeInstanceOf(Uint8Array);
    ok(await a.handle({ id: seq++, cmd: 'dropChat', peer: PEER }));
    expect(await raw(ia, hist(PEER))).toBeUndefined();
    expect(ok<{ chats: unknown[] }>(await a.handle({ id: seq++, cmd: 'chats' })).chats).toEqual([]);
  });

  it('keyPackages makes one-time and last-resort packages and saves the state', async () => {
    const idb = await withAccount();
    const r = ok<{ kps: string[]; lastResort?: string }>(await make(idb).handle({ id: 1, cmd: 'keyPackages', n: 3, lastResort: true }));
    expect([r.kps.length, fromB64(r.lastResort!)[0]]).toEqual([3, 1]);
    expect((await raw(idb, REC)).counter).toBe(2);
  });

  it('ticks (1:1): receiving sends a delivered receipt, opening sends read once; my messages move up only', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const out = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'tick', re: null, file: null, prev: null }));
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: out.mid }));
    const r = ok<{ resend: { ct: string; room: boolean }[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, out.ct)], dirs: {} }));
    expect(r.resend).toHaveLength(1);
    const rd = ok<{ out: { ct: string } | null }>(await b.handle({ id: seq++, cmd: 'read', peer: ACC }));
    expect(ok<{ out: unknown }>(await b.handle({ id: seq++, cmd: 'read', peer: ACC })).out).toBeNull();
    const st = async () => ok<{ msgs: { st: string }[] }>(await a.handle({ id: seq++, cmd: 'history', peer: PEER })).msgs[0]!.st;
    ok(await a.handle({ id: seq++, cmd: 'receive', items: [item(grp, rd.out!.ct)], dirs: {} }));
    expect(await st()).toBe('read');
    ok(await a.handle({ id: seq++, cmd: 'receive', items: [item(grp, r.resend[0]!.ct)], dirs: {} })); // a late "delivered"
    expect(await st()).toBe('read');
  });

  it('replies, reactions and delete-for-everyone travel inside MLS; only the author deletes', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const m1 = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'first', re: null, file: null, prev: null }));
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: m1.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, m1.ct)], dirs: {} }));
    const m2 = ok<{ ct: string; mid: string }>(await b.handle({ id: seq++, cmd: 'send', peer: ACC, text: 'reply', re: m1.mid, file: null, prev: null }));
    const rx = ok<{ ct: string }>(await b.handle({ id: seq++, cmd: 'react', peer: ACC, mid: m1.mid, e: '🔥' }));
    // b may not delete a's message
    expect(await b.handle({ id: seq++, cmd: 'unsend', peer: ACC, mid: m1.mid })).toMatchObject({ ok: false, code: 'not_allowed' });
    const forged = toB64(new Uint8Array([...fromB64(grp), ...fromB64(PEER), 200, ...rnd(16), ...enc.encode(JSON.stringify({ v: 2, t: 'del', id: m1.mid }))]));
    ok(await a.handle({ id: seq++, cmd: 'receive', items: [item(grp, m2.ct), item(grp, rx.ct), item(grp, forged)], dirs: {} }));
    type H = { msgs: { mid: string; text: string; re?: string; reacts?: Record<string, string>; del?: boolean }[] };
    let h = ok<H>(await a.handle({ id: seq++, cmd: 'history', peer: PEER }));
    expect(h.msgs.map((m) => [m.text, m.re, m.reacts])).toEqual([
      ['first', undefined, { [PEER]: '🔥' }],
      ['reply', m1.mid, undefined],
    ]);
    const del = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'unsend', peer: PEER, mid: m1.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, del.ct)], dirs: {} }));
    h = ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(h.msgs[0]).toMatchObject({ text: '', del: true });
    expect(h.msgs[0]!.reacts).toBeUndefined();
  });

  it('a blocked 1:1 drops what its peer sends and refuses to send', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    ok(await b.handle({ id: seq++, cmd: 'setChat', peer: ACC, blocked: true, gone: null, room: null }));
    const m = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'spam', re: null, file: null, prev: null }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, m.ct)], dirs: {} }));
    expect(ok<{ msgs: unknown[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs).toEqual([]);
    expect(await b.handle({ id: seq++, cmd: 'send', peer: ACC, text: 'x', re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'not_allowed' });
  });
});

describe('calls', () => {
  const sig = (peer: string, k: string, o: Record<string, unknown> = {}) =>
    ({ id: seq++, cmd: 'callSend', peer, c: C, k, video: null, sdp: null, to: null, ts: Date.now(), ...o }) as Req;
  const C = toB64(rnd(16));
  const SDP = 'v=0\r\na=fingerprint:sha-256 AB:CD\r\n';

  it('call messages reach the receive result with the authenticated sender device, never history; a ring is a ring', async () => {
    const { a, b, grp, PEER, pb } = await twoPeople();
    const fresh = ok<{ c: string; ct: string }>(await a.handle(sig(PEER, 'ring', { video: false, c: null })));
    expect(fresh.c).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(fresh.c).not.toBe(C);
    expect(await a.handle(sig(PEER, 'join', { c: null }))).toMatchObject({ ok: false, code: 'bad_input' }); // only a ring starts a call
    const ring = ok<{ ct: string; ring?: boolean; quiet: boolean; to?: string[]; c: string }>(await a.handle(sig(PEER, 'ring', { video: true })));
    expect([ring.ring, ring.quiet, ring.to, ring.c]).toEqual([true, true, undefined, C]);
    const offer = ok<{ ct: string; to?: string[] }>(await a.handle(sig(PEER, 'offer', { sdp: SDP, to: [pb.devices[0]!.dev] })));
    expect(offer.to).toEqual([pb.devices[0]!.dev]);
    const r = ok<{ calls: Record<string, unknown>[]; changed: string[] }>(
      await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, fresh.ct), item(grp, ring.ct), item(grp, offer.ct)], dirs: {} }),
    );
    expect(r.calls).toMatchObject([
      { peer: ACC, acc: ACC, dev: DEV, c: fresh.c, k: 'ring', video: false },
      { peer: ACC, acc: ACC, dev: DEV, c: C, k: 'ring', video: true },
      { peer: ACC, acc: ACC, dev: DEV, c: C, k: 'offer', sdp: SDP },
    ]);
    expect(typeof r.calls[0]!.sv).toBe('number');
    expect(r.changed).toEqual([]);
    expect(ok<{ msgs: unknown[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs).toEqual([]);
    expect(ok<{ msgs: unknown[] }>(await a.handle({ id: seq++, cmd: 'history', peer: PEER })).msgs).toEqual([]);
  });

  it('callSend refuses mismatched fields, sends to itself and blocked chats; a blocked account rings nothing', async () => {
    const { a, b, grp, PEER, pb } = await twoPeople();
    const bad = { ok: false, code: 'bad_input' };
    const pd = pb.devices[0]!.dev;
    expect(await a.handle(sig(PEER, 'offer', { to: [pd] }))).toMatchObject(bad); // no sdp
    expect(await a.handle(sig(PEER, 'offer', { sdp: SDP }))).toMatchObject(bad); // nobody to
    expect(await a.handle(sig(PEER, 'join', { sdp: SDP }))).toMatchObject(bad);
    expect(await a.handle(sig(PEER, 'ring'))).toMatchObject(bad); // no video flag
    // `to` rides inside MLS: an offer the server redirects to another device of the chat is dropped there.
    const other = ok<{ ct: string }>(await a.handle(sig(PEER, 'offer', { sdp: SDP, to: [toB64(rnd(16))] })));
    expect(ok<{ calls: unknown[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, other.ct)], dirs: {} })).calls).toEqual([]);
    expect(await a.handle(sig(PEER, 'leave', { video: false }))).toMatchObject(bad);
    expect(await a.handle(sig(PEER, 'answer', { sdp: SDP, to: [DEV] }))).toMatchObject(bad); // my own device
    expect(await a.handle(sig(PEER, 'answer', { sdp: 'x'.repeat(10_001), to: [pd] }))).toMatchObject({ ok: false });
    ok(await b.handle({ id: seq++, cmd: 'setChat', peer: ACC, blocked: true, gone: null, room: null }));
    expect(await b.handle(sig(ACC, 'ring', { video: false }))).toMatchObject({ ok: false, code: 'not_allowed' });
    const ring = ok<{ ct: string }>(await a.handle(sig(PEER, 'ring', { video: false })));
    expect(ok<{ calls: unknown[] }>(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, ring.ct)], dirs: {} })).calls).toEqual([]);
  });
});

describe('P2P files (I49)', () => {
  const S = 25 * 1024 * 1024 + 5;
  it('the manifest rides in MLS without reaching the UI; hashes must match its root, pieces their hash; open trims', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    expect(await a.handle({ id: seq++, cmd: 'p2pStart', s: 25 * 1024 * 1024 })).toMatchObject({ ok: false }); // that fits S3
    const st = ok<{ ref: string; n: number }>(await a.handle({ id: seq++, cmd: 'p2pStart', s: S }));
    expect(st.n).toBe(p2pChunks(S));
    const pieces: Uint8Array[] = [];
    for (let i = 0; i < st.n; i++) {
      if (i === 3) expect(await a.handle({ id: seq++, cmd: 'p2pSend', ref: st.ref, peer: PEER, n: 'x', m: '' })).toMatchObject({ ok: false, code: 'bad_input' }); // not all sealed
      const r = ok<{ piece: string; h: string }>(await a.handle({ id: seq++, cmd: 'p2pPush', ref: st.ref, data: toB64(new Uint8Array([i, i, i])) }));
      expect(r.h).toBe(toB64(sha256(fromB64(r.piece))));
      pieces.push(fromB64(r.piece));
    }
    const o = ok<{ ct: string; id: string; hashes: string; mid: string }>(await a.handle({ id: seq++, cmd: 'p2pSend', ref: st.ref, peer: PEER, n: 'film‮.mp4', m: 'video/mp4' }));
    expect(o.id).toBe(st.ref);
    expect(JSON.stringify(o)).not.toContain(toB64(new Uint8Array(32).fill(5))); // never the key
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, o.ct)], dirs: {} }));
    const hb = ok<{ msgs: { mid: string; p2p?: unknown }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs[0]!.p2p).toEqual({ id: st.ref, n: 'film.mp4', m: 'video/mp4', s: S });
    expect(JSON.stringify(hb)).not.toContain(toB64(new Uint8Array(32).fill(5)));
    const mid = hb.msgs[0]!.mid;
    const v = (o2: object) => b.handle({ id: seq++, cmd: 'p2pVerify', peer: ACC, mid, hashes: o.hashes, i: null, piece: null, ...o2 } as Req);
    ok(await v({}));
    ok(await v({ i: 2, piece: toB64(pieces[2]!) }));
    const bad = { ok: false, code: 'decrypt_failed' };
    expect(await v({ i: 2, piece: toB64(pieces[3]!) })).toMatchObject(bad); // another piece
    const forged = fromB64(o.hashes);
    forged[0]! ^= 1;
    expect(await v({ hashes: toB64(forged) })).toMatchObject(bad); // a list that isn't the root's
    expect(await v({ hashes: toB64(fromB64(o.hashes).slice(32)) })).toMatchObject(bad); // a short list
    const last = st.n - 1;
    const open = (i: number, piece = pieces[i]!) => b.handle({ id: seq++, cmd: 'p2pOpen', peer: ACC, mid, hashes: o.hashes, i, header: toB64(pieces[0]!.slice(0, 20)), piece: toB64(piece) });
    // Opening checks the piece's hash itself (any member holds the key; only the hashes bind the sender's pieces).
    expect(await open(2, pieces[3]!)).toMatchObject(bad);
    expect(fromB64(ok<{ data: string }>(await open(last)).data).length).toBe(S - last * 1024 * 1024); // 5 bytes: padding trimmed
    expect(fromB64(ok<{ data: string }>(await open(0)).data)).toEqual(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    // Deleted for everyone: the file is no longer this chat's.
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: o.mid }));
    const del = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'unsend', peer: PEER, mid: o.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, del.ct)], dirs: {} }));
    expect(await v({})).toMatchObject({ ok: false, code: 'not_allowed' });
  });
});

// ---- groups ----
describe('groups', () => {
  async function threePeople() {
    const { a, b, ia, ib, PEER, pa, pb } = await twoPeople();
    const P3 = toB64(rnd(16));
    const D3 = toB64(rnd(16));
    const ic = new IDBFactory();
    expect(await make(ic).handle({ id: 1, cmd: 'createAccount', acc: P3, dev: D3 })).toMatchObject({ ok: true });
    const c = make(ic);
    const pc = { ...profile(P3, OWN), devices: [{ dev: D3, devicePk: B(32), mlsPk: B(32), deviceCert: B(64) }] };
    const ROOM = toB64(rnd(16));
    const members = [pa, pb, pc];
    const handles = Object.fromEntries(members.map((m) => [m.acc, m.handle]));
    const room = { id: ROOM, admins: [ACC], members: handles };
    const grp = toB64(rnd(16));
    const kps = [{ acc: PEER, dev: pb.devices[0]!.dev, kp: B(9) }, { acc: P3, dev: D3, kp: B(9) }];
    const cr = ok<{ welcome: string; resend: { ct: string; room: boolean }[] }>(
      await a.handle({ id: seq++, cmd: 'createChat', grp, members, kps, room: { ...room, name: 'Crew' } }),
    );
    const dirs = { [grp]: { members, room: { id: ROOM, admins: [ACC] } } };
    const w = { id: id13(), grp, kind: 'welcome' as const, ct: cr.welcome };
    for (const x of [b, c]) ok(await x.handle({ id: seq++, cmd: 'receive', items: [w, item(grp, cr.resend[0]!.ct)], dirs }));
    return { a, b, c, ia, ib, ic, grp, ROOM, PEER, P3, cr, members, room };
  }

  it('the creator sends the name first; members see the group and who wrote each message', async () => {
    const { a, b, c, grp, ROOM, cr } = await threePeople();
    expect(cr.resend).toHaveLength(1);
    expect(cr.resend[0]!.room).toBe(true);
    for (const x of [b, c])
      expect(ok<{ chats: { peer: string }[] }>(await x.handle({ id: seq++, cmd: 'chats' })).chats.find((ch) => ch.peer === ROOM)).toMatchObject({ handle: 'Crew', room: { admins: [ACC] } });
    const m = ok<{ ct: string; room: boolean }>(await b.handle({ id: seq++, cmd: 'send', peer: ROOM, text: 'yo', re: null, file: null, prev: null }));
    expect(m.room).toBe(true);
    const r = ok<{ resend: unknown[] }>(await c.handle({ id: seq++, cmd: 'receive', items: [item(grp, m.ct)], dirs: {} }));
    expect(r.resend).toEqual([]); // no receipts in groups
    void a;
  });

  it('only admins rename: the name from a member is ignored, and rename refuses non-admins', async () => {
    const { a, b, c, grp, ROOM } = await threePeople();
    expect(await b.handle({ id: seq++, cmd: 'rename', peer: ROOM, name: 'Mine' })).toMatchObject({ ok: false, code: 'not_allowed' });
    const forged = toB64(new Uint8Array([...fromB64(grp), ...fromB64((await b.handle({ id: seq++, cmd: 'publicKeys' }) as any).result.acc), 200, ...rnd(16), ...enc.encode(JSON.stringify({ v: 2, t: 'meta', name: 'Hijack' }))]));
    const ok1 = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'rename', peer: ROOM, name: 'Crew 2' }));
    ok(await c.handle({ id: seq++, cmd: 'receive', items: [item(grp, forged), item(grp, ok1.ct)], dirs: {} }));
    expect(ok<{ chat: { handle: string } }>(await c.handle({ id: seq++, cmd: 'history', peer: ROOM })).chat.handle).toBe('Crew 2');
  });

  it('a Welcome whose members are not the room the server lists is ignored', async () => {
    const { members } = await threePeople();
    const ix = new IDBFactory();
    const X = toB64(rnd(16));
    expect(await make(ix).handle({ id: 1, cmd: 'createAccount', acc: X, dev: toB64(rnd(16)) })).toMatchObject({ ok: true });
    const g = toB64(rnd(16));
    const x = make(ix);
    // x is not among the listed members
    ok(await x.handle({ id: seq++, cmd: 'receive', items: [{ id: id13(), grp: g, kind: 'welcome', ct: g }], dirs: { [g]: { members, room: { id: toB64(rnd(16)), admins: [ACC] } } } }));
    expect(ok<{ chats: unknown[] }>(await x.handle({ id: seq++, cmd: 'chats' })).chats).toEqual([]);
  });

  it('gone: a removed member keeps the history but can not send', async () => {
    const { c, ROOM } = await threePeople();
    ok(await c.handle({ id: seq++, cmd: 'setChat', peer: ROOM, blocked: null, gone: true, room: null }));
    expect(await c.handle({ id: seq++, cmd: 'send', peer: ROOM, text: 'x', re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'not_allowed' });
  });

  let nonce = 210; // the fake's per-message number (a reused one fails like a replay)
  const forge = (grp: string, from: string, p: object) => toB64(new Uint8Array([...fromB64(grp), ...fromB64(from), nonce++, ...rnd(16), ...enc.encode(JSON.stringify(p))]));
  type H = { chat: { handle: string; room?: unknown }; msgs: { mid: string; text: string; st: string; from?: string; del?: boolean; reacts?: unknown }[] };

  it('H1: a room whose id is an account never replaces or poses as a 1:1', async () => {
    const { b, members } = await threePeople();
    const g = toB64(rnd(16));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [{ id: id13(), grp: g, kind: 'welcome', ct: g }], dirs: { [g]: { members, room: { id: ACC, admins: [ACC] } } } }));
    const h = ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(h.chat.room).toBeUndefined();
    expect(ok<{ chats: { grp: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' })).chats.some((x) => x.grp === g)).toBe(false);
  });

  it('M2: pending messages fail, not resend, when the new group has more members', async () => {
    const { a, ROOM, members, room } = await threePeople();
    ok(await a.handle({ id: seq++, cmd: 'send', peer: ROOM, text: 'before', re: null, file: null, prev: null }));
    const D = toB64(rnd(16));
    const pd = { ...profile(toB64(rnd(16)), OWN), devices: [{ dev: D, devicePk: B(32), mlsPk: B(32), deviceCert: B(64) }] };
    const all = [...members, pd];
    const kps = all.filter((m) => m.acc !== ACC).map((m) => ({ acc: m.acc, dev: m.devices[0]!.dev, kp: B(9) }));
    const r = ok<{ resend: unknown[] }>(
      await a.handle({ id: seq++, cmd: 'createChat', grp: toB64(rnd(16)), members: all, kps, room: { ...room, members: { ...room.members, [pd.acc]: pd.handle } } }),
    );
    expect(r.resend).toHaveLength(1); // the name only
    const h = ok<H & { pending: unknown[] }>(await a.handle({ id: seq++, cmd: 'history', peer: ROOM }));
    expect([h.msgs[0]!.st, h.pending]).toEqual(['failed', []]);
    expect(await a.handle({ id: seq++, cmd: 'unsend', peer: ROOM, mid: h.msgs[0]!.mid })).toMatchObject({ ok: false, code: 'not_allowed' });
  });

  it("M3: another member's copy of a message id is kept under a fresh id; the author's delete hits only theirs", async () => {
    const { a, b, grp, ROOM, P3 } = await threePeople();
    const m = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: ROOM, text: 'real', re: null, file: null, prev: null }));
    const fake = forge(grp, P3, { v: 2, t: 'msg', id: m.mid, text: 'fake', ts: 1 });
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, m.ct), item(grp, fake)], dirs: {} }));
    let h = ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ROOM }));
    expect(h.msgs.map((x) => [x.text, x.from])).toEqual([['real', ACC], ['fake', P3]]);
    expect(h.msgs[1]!.mid).not.toBe(m.mid);
    const del = ok<{ ct: string }>(await (async () => (ok(await a.handle({ id: seq++, cmd: 'markSent', peer: ROOM, mid: m.mid })), a.handle({ id: seq++, cmd: 'unsend', peer: ROOM, mid: m.mid })))());
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, del.ct)], dirs: {} }));
    h = ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ROOM }));
    expect(h.msgs.map((x) => !!x.del)).toEqual([true, false]);
  });

  it('names lose bidi, zero-width and leading @; an empty name is ignored; reactions must be emoji', async () => {
    const { b, grp, ROOM } = await threePeople();
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, forge(grp, ACC, { v: 2, t: 'meta', name: '‮@​bob ' }))], dirs: {} }));
    expect(ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ROOM })).chat.handle).toBe('bob');
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, forge(grp, ACC, { v: 2, t: 'meta', name: '​⁦' }))], dirs: {} }));
    expect(ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ROOM })).chat.handle).toBe('bob');
    const m = ok<{ ct: string; mid: string }>(await b.handle({ id: seq++, cmd: 'send', peer: ROOM, text: 'x', re: null, file: null, prev: null }));
    expect(await b.handle({ id: seq++, cmd: 'react', peer: ROOM, mid: m.mid, e: 'lol' })).toMatchObject({ ok: false, code: 'bad_input' });
    ok(await b.handle({ id: seq++, cmd: 'markSent', peer: ROOM, mid: m.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, forge(grp, ACC, { v: 2, t: 'react', id: m.mid, e: '‮X' }))], dirs: {} }));
    expect(ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ROOM })).msgs[0]!.reacts).toBeUndefined();
    ok(await b.handle({ id: seq++, cmd: 'react', peer: ROOM, mid: m.mid, e: '👍🏽' }));
  });

  it('changedKeys names the members whose pinned key differs', async () => {
    const { a, members, PEER } = await threePeople();
    const moved = members.map((m) => (m.acc === PEER ? { ...m, identityPk: B(32).replace(/^./, 'A') } : m));
    expect(ok<{ accs: string[] }>(await a.handle({ id: seq++, cmd: 'changedKeys', members: moved })).accs).toEqual([PEER]);
  });
});

describe('history bundles (I38)', () => {
  type Seal = { restored: boolean; arks: string[]; bundles: { ref: string; chat: string; day: string; ct: string }[] };
  type H = { chat: { broken?: string }; msgs: { mid: string; text: string; st: string; del?: boolean; reacts?: Record<string, string> }[] };
  const DAY_MS = 86_400_000;
  const seal = async (e: ReturnType<typeof make>, devs: string[] | null = null) => ok<Seal>(await e.handle({ id: seq++, cmd: 'arcSeal', devs }));
  const asItems = (s: Seal) => s.bundles.map((b) => ({ chat: b.chat, day: b.day, dev: DEV, ct: b.ct }));
  const plain = (ct: string) => new TextDecoder().decode(fromB64(ct).slice(21));

  it("uploads today's changed chats once, and a wiped index pulls them back", async () => {
    const { a, ia, PEER, grp } = await twoPeople();
    const m = ok<{ mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'keep me', re: null, file: null, prev: null }));
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: m.mid }));
    const s = await seal(a);
    expect(s.restored).toBe(false);
    expect(s.bundles.map((b) => [b.chat, b.day])).toEqual([[PEER, utcDay(Date.now())]]);
    expect(plain(s.bundles[0]!.ct)).toContain('"st":"sent"');
    expect(plain(s.bundles[0]!.ct)).not.toContain('"ct"'); // no pending ciphertext in the archive
    ok(await a.handle({ id: seq++, cmd: 'arcDone', refs: s.bundles.map((b) => b.ref), arks: [], rotate: false }));
    expect((await seal(a)).bundles).toEqual([]);

    // The local history is wiped (the kcore state, and so the group, survive).
    await tx(ia, 'readwrite', (st) => [st.delete(INDEX), st.delete(hist(PEER))]);
    const r = ok<{ changed: string[] }>(await a.handle({ id: seq++, cmd: 'arcRestore', items: asItems(s), last: true }));
    expect(r.changed).toEqual([PEER]);
    const h = ok<H>(await a.handle({ id: seq++, cmd: 'history', peer: PEER }));
    expect(h.msgs.map((x) => [x.text, x.st])).toEqual([['keep me', 'sent']]);
    expect(h.chat.broken).toBeUndefined(); // kcore still has the group
    expect((await seal(a)).restored).toBe(true);
    // Messages still arrive in the restored chat.
    expect(ok<{ chats: { grp: string }[] }>(await a.handle({ id: seq++, cmd: 'chats' })).chats[0]!.grp).toBe(grp);
  });

  it('a restored chat whose group this device lost is broken (it restarts); bundles of another chat or day are skipped', async () => {
    const { a, PEER } = await twoPeople();
    ok(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file: null, prev: null }));
    const s = await seal(a);
    const fresh = make(await withAccount()); // a new device of the same account: no groups
    const items = asItems(s);
    const moved = { ...items[0]!, chat: toB64(rnd(16)) };
    ok(await fresh.handle({ id: seq++, cmd: 'arcRestore', items: [moved, ...items], last: true }));
    const list = ok<{ chats: { peer: string; broken?: string }[] }>(await fresh.handle({ id: seq++, cmd: 'chats' }));
    expect(list.chats).toEqual([expect.objectContaining({ peer: PEER, broken: 'failed' })]);
  });

  it("a change to an older message goes in today's bundle without its text; a restored delete wins", async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const { a, b, grp, PEER } = await twoPeople();
      const m = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'old secret', re: null, file: null, prev: null }));
      ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: m.mid }));
      ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, m.ct)], dirs: {} }));
      const day1 = await seal(b);
      vi.setSystemTime(Date.now() + DAY_MS);
      ok(await b.handle({ id: seq++, cmd: 'react', peer: ACC, mid: m.mid, e: '🔥' }));
      const both = await seal(b);
      expect(both.bundles.map((x) => x.day)).toEqual([utcDay(Date.now() - DAY_MS), utcDay(Date.now())]);
      const today = both.bundles[1]!;
      expect(plain(today.ct)).not.toContain('old secret');
      expect(plain(today.ct)).toContain('🔥');
      // Two days later the old marks move to today (the server takes only today and yesterday); no text moves.
      vi.setSystemTime(Date.now() + 2 * DAY_MS);
      const moved = (await seal(b)).bundles;
      expect(moved.map((x) => x.day)).toEqual([utcDay(Date.now())]);
      expect(plain(moved[0]!.ct)).not.toContain('old secret');
      ok(await b.handle({ id: seq++, cmd: 'arcDone', refs: moved.map((x) => x.ref), arks: [], rotate: false }));

      // Restore: the day-1 copy, then a later bundle that deletes it.
      const del = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'unsend', peer: PEER, mid: m.mid }));
      ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, del.ct)], dirs: {} }));
      const later = (await seal(b)).bundles.map((x) => ({ chat: x.chat, day: x.day, dev: DEV, ct: x.ct }));
      // Every later bundle of the chat carries the delete, so a restore never brings the text back.
      vi.setSystemTime(Date.now() + DAY_MS);
      ok(await b.handle({ id: seq++, cmd: 'send', peer: ACC, text: 'next day', re: null, file: null, prev: null }));
      const next = (await seal(b)).bundles.find((x) => x.day === utcDay(Date.now()))!;
      expect(plain(next.ct)).toContain(`{"mid":"${m.mid}","st":"in","del":true}`);
      const ib2 = new IDBFactory(); // a new device of b's account
      ok(await make(ib2).handle({ id: 1, cmd: 'createAccount', acc: PEER, dev: toB64(rnd(16)) }));
      const fresh = make(ib2);
      ok(await fresh.handle({ id: seq++, cmd: 'arcRestore', items: [...later, ...asItems(day1)], last: true }));
      const h = ok<H>(await fresh.handle({ id: seq++, cmd: 'history', peer: ACC }));
      expect(h.msgs).toEqual([expect.objectContaining({ mid: m.mid, text: '', del: true })]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('rotates only when this device is left alone after another one, and keeps the sealed key until it is on the server', async () => {
    const { a } = await twoPeople();
    const OTHER = toB64(rnd(16));
    const first = await seal(a, [DEV]); // first sight of the device list: one rotation, as nobody knows what came before
    expect(first.arks).toHaveLength(1);
    ok(await a.handle({ id: seq++, cmd: 'arcDone', refs: [], arks: first.arks, rotate: false }));
    expect((await seal(a, [DEV])).arks).toEqual([]);
    expect((await seal(a, [DEV, OTHER])).arks).toEqual([]); // a device was linked: no rotation
    const r = await seal(a, [DEV]); // it was removed
    expect(r.arks).toHaveLength(1);
    expect((await seal(a, [DEV])).arks).toEqual(r.arks); // not posted yet: offered again, no second rotation
    ok(await a.handle({ id: seq++, cmd: 'arcDone', refs: [], arks: r.arks, rotate: false }));
    expect((await seal(a, [DEV])).arks).toEqual([]);
    // epoch_taken: the device rotates again, so its bundles get an epoch whose key is on the server.
    ok(await a.handle({ id: seq++, cmd: 'arcDone', refs: [], arks: [], rotate: true }));
    const again = await seal(a, [DEV]);
    expect(again.arks).toHaveLength(1);
    expect(again.arks).not.toEqual(r.arks);
  });

  it('approving a new device rotates first, and its removal later rotates again (same session, no device check between)', async () => {
    const e = make(await withAccount());
    const offer = () => ({ dev: toB64(rnd(16)), epk: B(32), devicePk: B(32), mlsPk: B(32), msgA: B(33) });
    ok(await e.handle({ id: seq++, cmd: 'linkApprove', code: LINK_CODE, ...offer() }));
    const s = await seal(e);
    expect(s.arks).toHaveLength(1); // a device removed before the last sync can't read what comes next
    ok(await e.handle({ id: seq++, cmd: 'arcDone', refs: [], arks: s.arks, rotate: false }));
    const r = await seal(e, [DEV]); // the linked device was removed: it holds the current epoch, so this rotates
    expect(r.arks).toHaveLength(1);
    expect(r.arks).not.toEqual(s.arks);
  });

  it('a restored message keeps its server day, so a later change never re-archives its text (I4)', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const { a, b, ib, grp, PEER } = await twoPeople();
      const m = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'from yesterday', re: null, file: null, prev: null }));
      const y = String(Date.now() - DAY_MS).padStart(13, '0') + toB64(rnd(6)); // the server took it yesterday
      ok(await b.handle({ id: seq++, cmd: 'receive', items: [{ id: y, grp, kind: 'app' as const, ct: m.ct }], dirs: {} }));
      const s = await seal(b);
      expect(s.bundles.map((x) => x.day)).toEqual([utcDay(Date.now() - DAY_MS)]);
      ok(await b.handle({ id: seq++, cmd: 'arcDone', refs: s.bundles.map((x) => x.ref), arks: [], rotate: false }));
      await tx(ib, 'readwrite', (st) => [st.delete(INDEX), st.delete(hist(ACC))]);
      ok(await b.handle({ id: seq++, cmd: 'arcRestore', items: asItems(s), last: true }));
      ok(await b.handle({ id: seq++, cmd: 'react', peer: ACC, mid: m.mid, e: '🔥' }));
      const today = (await seal(b)).bundles;
      expect(today.map((x) => x.day)).toEqual([utcDay(Date.now())]);
      expect(plain(today[0]!.ct)).toContain('🔥');
      expect(plain(today[0]!.ct)).not.toContain('from yesterday');
    } finally {
      vi.useRealTimers();
    }
  });

  it("a late delivery's text goes only in the bundle of the server's day, never in today's (I4)", async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const m = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'late text', re: null, file: null, prev: null }));
    const old = String(Date.now() - 3 * DAY_MS).padStart(13, '0') + toB64(rnd(6)); // the server took it 3 days ago
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [{ id: old, grp, kind: 'app' as const, ct: m.ct }], dirs: {} }));
    expect(ok<H>(await b.handle({ id: seq++, cmd: 'history', peer: ACC })).msgs.map((x) => x.text)).toEqual(['late text']);
    const s = await seal(b);
    expect(s.bundles.map((x) => plain(x.ct)).join()).not.toContain('late text');
  });

  it('recovery rotates at once and keeps an index the same account left on the device', async () => {
    const idb = await withAccount();
    const e = make(idb);
    ok(await e.handle({ id: seq++, cmd: 'reset' }));
    ok(await e.handle({ id: seq++, cmd: 'restoreAccount', words: 'abandon', backup: 'AA', arks: [toB64(new Uint8Array([0, 0, 0, 1, 5]))], acc: ACC, dev: DEV }));
    const s = await seal(e);
    expect(s.arks).toHaveLength(1);
    expect(s.restored).toBe(false);
  });

  it('hashEmails: SHA-256 of the trimmed, lowercased address', async () => {
    const r = ok<{ hashes: string[] }>(await make(new IDBFactory()).handle({ id: seq++, cmd: 'hashEmails', emails: [' Friend@Example.COM '] }));
    const want = toB64(new Uint8Array(await subtle.digest('SHA-256', enc.encode('friend@example.com'))));
    expect(r.hashes).toEqual([want]);
  });
});

// ---- attachments and link previews (I41) ----
describe('files and previews (I41)', () => {
  const fid = (n: number) => `20261218.${sealedLen(n)}.${toB64(rnd(16))}`;
  const FID = fid(11); // 'photo bytes'
  /** A's real ciphertext with its plaintext swapped (the fake MLS frame is grp ‖ acc ‖ n ‖ dev ‖ plaintext). */
  let n = 200;
  const forge = (ct: string, payload: unknown) => {
    const head = fromB64(ct).slice(0, 49);
    head[32] = n++; // a fresh fake ratchet step for each
    return toB64(new Uint8Array([...head, ...new TextEncoder().encode(JSON.stringify(payload))]));
  };

  it('a file goes A -> B: the key rides in MLS, the UI never sees it, and B opens the bytes trimmed to their size', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const data = new TextEncoder().encode('photo bytes');
    const sealed = ok<{ ref: string; ct: string }>(await a.handle({ id: seq++, cmd: 'fileSeal', data: toB64(data) }));
    expect(Object.keys(sealed).sort()).toEqual(['ct', 'ref']);
    const file = { ref: sealed.ref, id: FID, n: 'cat‮gpj.exe/..\\x', m: 'image/jpeg', w: 640, h: 480 };
    const out = ok<{ ct: string; mid: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: '', re: null, file, prev: null }));
    // The ref is spent: a second send naming it fails.
    expect(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'again', re: null, file, prev: null })).toMatchObject({ ok: false, code: 'bad_input' });
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, out.ct)], dirs: {} }));
    const hb = ok<{ msgs: { mid: string; text: string; file?: Record<string, unknown> }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs[0]!.file).toEqual({ id: FID, n: 'catgpj.exe..x', m: 'image/jpeg', s: data.length, w: 640, h: 480 });
    expect(JSON.stringify(hb)).not.toContain('key');
    const list = ok<{ chats: { last: string }[] }>(await b.handle({ id: seq++, cmd: 'chats' }));
    expect(list.chats[0]!.last).toBe('📎 catgpj.exe..x');
    const got = ok<{ data: string }>(await b.handle({ id: seq++, cmd: 'fileOpen', peer: ACC, mid: hb.msgs[0]!.mid, part: 'f', ct: sealed.ct }));
    expect(new TextDecoder().decode(fromB64(got.data))).toBe('photo bytes');
    // Another file's bytes don't open with this message's key; a message without a file has nothing to open.
    const other = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'fileSeal', data: toB64(data) }));
    expect(await b.handle({ id: seq++, cmd: 'fileOpen', peer: ACC, mid: hb.msgs[0]!.mid, part: 'f', ct: other.ct })).toMatchObject({ ok: false });
    expect(await b.handle({ id: seq++, cmd: 'fileOpen', peer: ACC, mid: hb.msgs[0]!.mid, part: 'i', ct: sealed.ct })).toMatchObject({ ok: false, code: 'not_allowed' });
  });

  it('a delete for everyone drops the file and the preview, and the file no longer opens', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const sealed = ok<{ ref: string; ct: string }>(await a.handle({ id: seq++, cmd: 'fileSeal', data: toB64(rnd(50)) }));
    const prev = { u: 'https://example.com/a', t: 'Example', d: 'desc', s: 'example.com', img: null };
    const out = ok<{ ct: string; mid: string }>(
      await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'see https://example.com/a', re: null, file: { ref: sealed.ref, id: fid(50), n: 'x.bin', m: '', w: null, h: null }, prev }),
    );
    ok(await a.handle({ id: seq++, cmd: 'markSent', peer: PEER, mid: out.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, out.ct)], dirs: {} }));
    let hb = ok<{ msgs: { mid: string; prev?: unknown; file?: unknown }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs[0]!.prev).toEqual({ u: 'https://example.com/a', t: 'Example', d: 'desc', s: 'example.com' });
    const del = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'unsend', peer: PEER, mid: out.mid }));
    ok(await b.handle({ id: seq++, cmd: 'receive', items: [item(grp, del.ct)], dirs: {} }));
    hb = ok(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect([hb.msgs[0]!.file, hb.msgs[0]!.prev]).toEqual([undefined, undefined]);
    expect(await b.handle({ id: seq++, cmd: 'fileOpen', peer: ACC, mid: out.mid, part: 'f', ct: sealed.ct })).toMatchObject({ ok: false, code: 'not_allowed' });
    const ha = ok<{ msgs: { file?: unknown }[] }>(await a.handle({ id: seq++, cmd: 'history', peer: PEER }));
    expect(ha.msgs[0]!.file).toBeUndefined();
  });

  it('a preview whose link is not http(s), or a file without its fields, is skipped; text is cleaned', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const base = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file: null, prev: null })).ct;
    const msg = (extra: object) => forge(base, { v: 2, t: 'msg', id: toB64(rnd(16)), text: 'hello', ts: 1, ...extra });
    const items = [
      msg({ p: { u: 'javascript:alert(1)', t: 'click' } }),
      msg({ p: { u: 'data:text/html,hi', t: 'click' } }),
      msg({ f: { id: FID, n: 'a' } }),
      msg({ f: { id: '../../arc/x', key: B(32), n: 'a', m: '', s: 1 } }),
      msg({ p: { u: 'https://ok.example/', t: 'T‮itle\u0000', d: 'line two', x: 1 } }),
      forge(base, { v: 2, t: 'msg', id: toB64(rnd(16)), text: '', ts: 1 }),
      msg({ p: { u: 'https://ok.example/', t: 'Fine‮ and⁦ clean' } }),
    ].map((ct) => item(grp, ct));
    ok(await b.handle({ id: seq++, cmd: 'receive', items, dirs: {} }));
    const hb = ok<{ msgs: { text: string; prev?: { t: string } }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs.map((m) => m.prev?.t ?? null)).toEqual(['Fine and clean']);
  });

  it('send refuses a file this worker did not seal, and an empty message', async () => {
    const { a, PEER } = await twoPeople();
    const file = { ref: toB64(rnd(16)), id: FID, n: 'x', m: '', w: null, h: null };
    expect(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file, prev: null })).toMatchObject({ ok: false, code: 'bad_input' });
    expect(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: '', re: null, file: null, prev: null })).toMatchObject({ ok: false, code: 'bad_input' });
    // A fid whose size isn't this file's ciphertext size: not this file's upload.
    const sealed = ok<{ ref: string }>(await a.handle({ id: seq++, cmd: 'fileSeal', data: toB64(rnd(11)) }));
    expect(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file: { ...file, ref: sealed.ref, id: fid(12_000) }, prev: null })).toMatchObject({ ok: false, code: 'bad_input' });
  });

  it('a file whose stated size is not its ciphertext size is dropped (no 25 MiB auto-download called 1 byte)', async () => {
    const { a, b, grp, PEER } = await twoPeople();
    const base = ok<{ ct: string }>(await a.handle({ id: seq++, cmd: 'send', peer: PEER, text: 'x', re: null, file: null, prev: null })).ct;
    const f = (s: number, id: string) => ({ id, key: toB64(rnd(32)), n: 'big.jpg', m: 'image/jpeg', s });
    const items = [
      forge(base, { v: 2, t: 'msg', id: toB64(rnd(16)), text: '', ts: 1, f: f(1, fid(25 * 1024 * 1024)) }),
      forge(base, { v: 2, t: 'msg', id: toB64(rnd(16)), text: 'kept', ts: 1, f: f(1, fid(25 * 1024 * 1024)), p: { u: 'https://a.example/', t: 'T', i: f(1, fid(5000)) } }),
      forge(base, { v: 2, t: 'msg', id: toB64(rnd(16)), text: '', ts: 1, f: f(5000, fid(5000)) }),
    ].map((ct) => item(grp, ct));
    ok(await b.handle({ id: seq++, cmd: 'receive', items, dirs: {} }));
    const hb = ok<{ msgs: { mid: string; text: string; file?: { s: number }; prev?: { img?: unknown } }[] }>(await b.handle({ id: seq++, cmd: 'history', peer: ACC }));
    expect(hb.msgs.map((m) => [m.text, m.file?.s ?? null, m.prev ? 'img' in m.prev : null])).toEqual([
      ['kept', null, false],
      ['', 5000, null],
    ]);
    // fileOpen also wants exactly that many ciphertext bytes.
    const short = toB64(new Uint8Array(sealedLen(5000) - 1));
    expect(await b.handle({ id: seq++, cmd: 'fileOpen', peer: ACC, mid: hb.msgs[1]!.mid, part: 'f', ct: short })).toMatchObject({ ok: false, code: 'decrypt_failed' });
  });

  it('padme and sealedLen match kcore (crates/kcore/tests/file.rs)', () => {
    expect([0, 1, 2, 3, 9, 100, 1000].map(padme)).toEqual([0, 1, 2, 3, 10, 104, 1024]);
    expect(padme(25 * 1024 * 1024)).toBe(25 * 1024 * 1024);
    expect(sealedLen(0)).toBe(36);
    expect(sealedLen(1024 * 1024)).toBe(1 + 19 + 1024 * 1024 + 16);
    // P2P sizes up to 2 GiB: no 32-bit overflow, same values as the bitwise form below 2^30.
    const bitwise = (n: number) => {
      const e = 31 - Math.clz32(n);
      const mask = (1 << (e - (31 - Math.clz32(e)) - 1)) - 1;
      return (n + mask) & ~mask;
    };
    for (let n = 2; n < 2 ** 30; n = Math.floor(n * 1.37) + 1) expect(padme(n)).toBe(bitwise(n));
    expect([padme(2 ** 31), p2pChunks(2 ** 31), p2pChunks(0)]).toEqual([2 ** 31, 2048, 1]);
    expect(padme(2 ** 31 - 1)).toBe(2 ** 31);
    // Pieces add up to the sealed length (kcore: the pieces joined are a sealed file).
    for (const n of [0, 1, 1024 * 1024, 3 * 1024 * 1024 + 5, 500_000_000]) {
      let sum = 0;
      for (let i = 0; i < p2pChunks(n); i++) sum += pieceLen(n, i);
      expect(sum).toBe(sealedLen(n));
    }
  });
});
