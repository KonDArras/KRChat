import { describe, expect, it, vi } from 'vitest';
import { parseReq, reply, type Res } from './protocol.ts';

const ok = (result: unknown) => ({ id: 1, ok: true, result }) as Res;
const A = 'A'.repeat(22);
const N = 'B'.repeat(43);
const pub = { identityPk: N, devicePk: N, mlsPk: N, deviceCert: 'C'.repeat(86) };

describe('reply() guard (I2)', () => {
  it('passes plain replies, including the createAccount reply with words and backup.data', () => {
    const post = vi.fn();
    reply(post, ok({ status: 'ready', acc: A, dev: A }));
    reply(post, ok({ counter: 3 }));
    reply(post, ok({ acc: A, dev: A, pub, words: 'abandon '.repeat(23) + 'art', backup: { id: N, auth: N, data: 'D'.repeat(171) } }));
    reply(post, ok({ sig: 'S'.repeat(86) }));
    reply(post, ok({ restored: false, arks: ['AAAA'], bundles: [{ ref: 'x/20261214', chat: A, day: '20261214', ct: 'Zz' }] })); // arcSeal
    reply(post, ok({ hashes: [N] })); // hashEmails
    reply(post, ok({ backupId: N, backupAuth: N }));
    reply(post, { id: 2, ok: false, code: 'stale_state' });
    expect(post).toHaveBeenCalledTimes(8);
  });
  it('refuses CryptoKey, bytes and key-like fields, and never posts', async () => {
    const post = vi.fn();
    const ck = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const bad = [
      ok({ status: ck }),
      ok({ counter: new Uint8Array(4) }),
      ok({ counter: new ArrayBuffer(4) }),
      ok({ counter: new DataView(new ArrayBuffer(4)) }),
      ok({ backup: { id: N, auth: N, data: new Uint8Array(4) } }), // backup.data passes only as a string
      ok({ sig: new Uint8Array(64) }),
      ok({ key: 1 }),
      ok({ blob: 1 }),
      ok({ wrappedKey: 1 }),
      ok({ identity_sk: 'x' }),
      ok({ archiveKey: 'x' }),
      ok({ nested: { deep: { State: 1 } } }),
    ];
    for (const r of bad) expect(() => reply(post, r)).toThrow();
    expect(post).not.toHaveBeenCalled();
  });
});

describe('parseReq', () => {
  it('accepts every command with exactly its fields', () => {
    const good = [
      { id: 1, cmd: 'boot' },
      { id: 2, cmd: 'checkpoint' },
      { id: 3, cmd: 'publicKeys' },
      { id: 4, cmd: 'reset' },
      { id: 5, cmd: 'createAccount', acc: A, dev: 'a-_0'.repeat(5) + 'xy' },
      { id: 6, cmd: 'signSession', nonce: N },
      { id: 7, cmd: 'recoveryProof', words: 'abandon ability' },
      { id: 8, cmd: 'restoreAccount', words: 'w', backup: 'Zz-_', arks: [], acc: A, dev: A },
      { id: 9, cmd: 'arcSeal', devs: null },
      { id: 10, cmd: 'arcDone', refs: [], arks: [], rotate: false },
      { id: 11, cmd: 'arcRestore', items: [{ chat: A, day: '20261214', dev: A, ct: 'Zz' }], last: false },
      { id: 12, cmd: 'hashEmails', emails: ['a@b.c'] },
    ];
    for (const g of good) expect(parseReq(g)).toEqual(g);
  });
  it('rejects unknown commands, extra or missing fields and malformed values', () => {
    for (const x of [
      null,
      'boot',
      1,
      [],
      {},
      { id: 1 },
      { id: '1', cmd: 'boot' },
      { id: 1.5, cmd: 'boot' },
      { id: 1, cmd: 'export' },
      { id: 1, cmd: 'toString' },
      { id: 1, cmd: 'boot', extra: 1 },
      { id: 1, cmd: 'createAccount', acc: A },
      { id: 1, cmd: 'createAccount', acc: A, dev: A, words: 'x' },
      { id: 1, cmd: 'createAccount', acc: A + 'A', dev: A },
      { id: 1, cmd: 'createAccount', acc: 'A'.repeat(21) + '=', dev: A },
      { id: 1, cmd: 'signSession', nonce: 'B'.repeat(42) },
      { id: 1, cmd: 'signSession', nonce: 7 },
      { id: 1, cmd: 'recoveryProof', words: '' },
      { id: 1, cmd: 'recoveryProof', words: 'w'.repeat(301) },
      { id: 1, cmd: 'restoreAccount', words: 'w', backup: 'Z'.repeat(513), arks: [], acc: A, dev: A },
      { id: 1, cmd: 'restoreAccount', words: 'w', backup: 'a+b/', arks: [], acc: A, dev: A },
      { id: 1, cmd: 'restoreAccount', words: 'w', backup: 'Zz', arks: ['short'], acc: A, dev: A },
      { id: 1, cmd: 'arcSeal', devs: [A, A, A] },
      { id: 1, cmd: 'arcRestore', items: [{ chat: A, day: '2026-12-14', dev: A, ct: 'Zz' }], last: true },
      { id: 1, cmd: 'hashEmails', emails: [] },
    ])
      expect(parseReq(x)).toBeNull();
  });
});
