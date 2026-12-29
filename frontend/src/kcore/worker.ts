// The only file that imports the kcore WASM or touches crypto globals (I2). K and the state blob never leave this worker.
import init, { Client, FileSealer, link_lookup, link_start, open_file, open_piece, recovery_proof, safety_number, seal_file, sha256 } from './wasm/kcore.js';
import { createEngine, type Deps, type KClientStatic } from './engine.ts';
import { parseReq, reply, type Res } from './protocol.ts';

const ready = init();
const engine = createEngine({
  idb: indexedDB,
  subtle: crypto.subtle,
  randomIv: () => crypto.getRandomValues(new Uint8Array(12)),
  randomId: () => crypto.getRandomValues(new Uint8Array(16)),
  locks: navigator.locks,
  Client: Client satisfies KClientStatic,
  recoveryProof: recovery_proof satisfies Deps['recoveryProof'],
  linkStart: link_start satisfies Deps['linkStart'],
  linkLookup: link_lookup satisfies Deps['linkLookup'],
  sealFile: seal_file satisfies Deps['sealFile'],
  openFile: open_file satisfies Deps['openFile'],
  fileSealer: (len) => new FileSealer(len),
  openPiece: open_piece satisfies Deps['openPiece'],
  sha256: sha256 satisfies Deps['sha256'],
  safetyNumber: safety_number satisfies Deps['safetyNumber'],
});
const post = (r: Res) => self.postMessage(r);

// No promise chain here: navigator.locks inside the engine orders the commands.
self.onmessage = async (e: MessageEvent<unknown>) => {
  const req = parseReq(e.data);
  const id = (e.data as { id?: unknown } | null)?.id;
  if (!req) return reply(post, { id: typeof id === 'number' ? id : 0, ok: false, code: 'bad_input' });
  try {
    await ready;
    reply(post, await engine.handle(req));
  } catch {
    reply(post, { id: req.id, ok: false, code: 'internal' });
  }
};
