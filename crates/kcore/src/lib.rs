//! kcore wasm-bindgen boundary. Thin wrapper over [`core`]; every error crosses as a bare code.
#![forbid(unsafe_code)]

pub mod account;
pub mod archive;
pub mod bip39;
pub mod core;
pub mod file;
pub mod link;

use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::core::KcoreError;

fn js(e: KcoreError) -> JsError {
    JsError::new(&e.to_string())
}

#[wasm_bindgen]
pub struct Client {
    inner: crate::core::Client,
}

#[wasm_bindgen(getter_with_clone)]
pub struct AddResult {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct StateExport {
    key: Zeroizing<Vec<u8>>,
    pub blob: Vec<u8>,
}

#[wasm_bindgen]
impl StateExport {
    /// Moves the 32-byte K out; a second call returns an empty array. Zeroing across the
    /// wasm-bindgen boundary is best effort: the copy into JS and the freed transfer buffer are not zeroed.
    pub fn take_key(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.key)
    }
}

/// Result of `Client.create_account`. `backup`, `backup_id` and `backup_auth` go to the server.
#[wasm_bindgen(getter_with_clone)]
pub struct NewAccount {
    client: Option<Client>,
    words: Zeroizing<String>,
    pub backup: Vec<u8>,
    pub backup_id: Vec<u8>,
    pub backup_auth: Vec<u8>,
}

#[wasm_bindgen]
impl NewAccount {
    /// Moves the client out; a second call fails with `bad_input`.
    pub fn take_client(&mut self) -> Result<Client, JsError> {
        self.client.take().ok_or_else(|| js(KcoreError::BadInput))
    }

    /// The 24 recovery words, once: the stored copy is zeroed and a second call returns "".
    /// The JS string and the freed transfer buffer are not zeroed (best effort, like `take_key`).
    pub fn take_words(&mut self) -> String {
        let words = self.words.to_string();
        self.words.zeroize();
        words
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct PublicKeys {
    pub identity_pk: Vec<u8>,
    pub device_pk: Vec<u8>,
    pub mls_pk: Vec<u8>,
    pub device_cert: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct RecoveryProof {
    pub backup_id: Vec<u8>,
    pub backup_auth: Vec<u8>,
}

/// `backup_id` and `backup_auth` for the typed recovery words (`bad_code` if they don't parse).
#[wasm_bindgen]
pub fn recovery_proof(words: &str) -> Result<RecoveryProof, JsError> {
    let p = crate::account::recovery_proof(words).map_err(js)?;
    Ok(RecoveryProof { backup_id: p.backup_id, backup_auth: p.backup_auth })
}

/// A link in progress on the new device: its keys and SPAKE2 state stay in WASM memory until `finish`.
#[wasm_bindgen(getter_with_clone)]
pub struct LinkPending {
    inner: Option<crate::link::LinkPending>,
    words: Zeroizing<String>,
    pub nameplate: u16,
    pub poll: Vec<u8>,
    pub epk: Vec<u8>,
    pub device_pk: Vec<u8>,
    pub mls_pk: Vec<u8>,
    pub msg_a: Vec<u8>,
}

#[wasm_bindgen]
impl LinkPending {
    /// The 4 words to show (and draw as a QR), once (like `take_words`).
    pub fn take_words(&mut self) -> String {
        let c = self.words.to_string();
        self.words.zeroize();
        c
    }

    /// Consumes the pending keys and SPAKE2 state: one reply per offer; a second call fails with `bad_input`.
    pub fn finish(&mut self, acc: &[u8], dev: &[u8], identity_pk: &[u8], msg_b: &[u8], sealed: &[u8]) -> Result<Client, JsError> {
        let p = self.inner.take().ok_or_else(|| js(KcoreError::BadInput))?;
        p.finish(acc, dev, identity_pk, msg_b, sealed).map(|inner| Client { inner }).map_err(js)
    }
}

#[wasm_bindgen]
pub fn link_start() -> Result<LinkPending, JsError> {
    let (p, o) = crate::link::start().map_err(js)?;
    Ok(LinkPending {
        inner: Some(p),
        words: o.words,
        nameplate: o.nameplate,
        poll: o.poll.to_vec(),
        epk: o.epk,
        device_pk: o.device_pk.to_vec(),
        mls_pk: o.mls_pk,
        msg_a: o.msg_a,
    })
}

/// The nameplate of typed or scanned words (`bad_code` unless they are 4 list words).
#[wasm_bindgen]
pub fn link_lookup(words: &str) -> Result<u16, JsError> {
    crate::link::lookup_of(words).map_err(js)
}

#[wasm_bindgen(getter_with_clone)]
pub struct LinkReply {
    pub identity_pk: Vec<u8>,
    pub msg_b: Vec<u8>,
    pub sealed: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct Incoming {
    pub group_id: Vec<u8>,
    pub sender_acc: Vec<u8>,
    pub sender_dev: Vec<u8>,
    pub plaintext: Vec<u8>,
    pub epoch: u64,
}

/// `acc ‖ dev ‖ leaf (u32 BE) ‖ fingerprint8` per member, concatenated (44 bytes each).
pub const MEMBER_LEN: usize = 16 + 16 + 4 + 8;

/// Splits `u32 BE length ‖ bytes` records (how JS passes a list of KeyPackages across the boundary).
fn unpack(mut b: &[u8]) -> Result<Vec<Vec<u8>>, JsError> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, rest) = b.split_first_chunk::<4>().ok_or_else(|| js(KcoreError::BadInput))?;
        let n = u32::from_be_bytes(*n) as usize;
        // One KeyPackage per other device of a group: 100 members with 2 devices each, less this one.
        if rest.len() < n || out.len() >= 200 {
            return Err(js(KcoreError::BadInput));
        }
        out.push(rest[..n].to_vec());
        b = &rest[n..];
    }
    Ok(out)
}

#[wasm_bindgen]
impl Client {
    pub fn create_account(acc: &[u8], dev: &[u8]) -> Result<NewAccount, JsError> {
        let n = crate::core::Client::create_account(acc, dev).map_err(js)?;
        Ok(NewAccount {
            client: Some(Client { inner: n.client }),
            words: n.words,
            backup: n.backup,
            backup_id: n.backup_id,
            backup_auth: n.backup_auth,
        })
    }

    /// `key` moves straight into `Zeroizing`, so this WASM copy is zeroed on drop.
    pub fn import_state(key: Vec<u8>, blob: &[u8], acc: &[u8], dev: &[u8]) -> Result<Client, JsError> {
        let key = Zeroizing::new(key);
        crate::core::Client::import_state(&key, blob, acc, dev).map(|inner| Client { inner }).map_err(js)
    }

    /// `arks`: the server's sealed epoch keys as `u32 BE length ‖ bytes` records.
    pub fn restore_account(words: &str, backup: &[u8], arks: &[u8], acc: &[u8], dev: &[u8]) -> Result<Client, JsError> {
        crate::core::Client::restore_account(words, backup, &unpack(arks)?, acc, dev).map(|inner| Client { inner }).map_err(js)
    }

    pub fn account_id(&self) -> Vec<u8> {
        self.inner.account_id().to_vec()
    }

    pub fn device_id(&self) -> Vec<u8> {
        self.inner.device_id().to_vec()
    }

    pub fn public_keys(&self) -> PublicKeys {
        let p = self.inner.public_keys();
        PublicKeys {
            identity_pk: p.identity_pk.to_vec(),
            device_pk: p.device_pk.to_vec(),
            mls_pk: p.mls_pk,
            device_cert: p.device_cert.to_vec(),
        }
    }

    /// Ed25519 signature by the device key over `"kara/session/v1" ‖ acc ‖ dev ‖ nonce`; nonce must be 32 bytes.
    pub fn sign_session(&self, nonce: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.sign_session(nonce).map(|s| s.to_vec()).map_err(js)
    }

    pub fn export_state(&self) -> Result<StateExport, JsError> {
        let e = self.inner.export_state().map_err(js)?;
        Ok(StateExport { key: e.key, blob: e.blob })
    }

    pub fn key_package(&mut self, last_resort: bool) -> Result<Vec<u8>, JsError> {
        self.inner.key_package(last_resort).map_err(js)
    }

    pub fn create_group(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        self.inner.create_group(group_id).map_err(js)
    }

    /// `key_packages`: `u32 BE length ‖ bytes` records. `devices`: DEVICE_LEN-byte records (core::DEVICE_LEN).
    pub fn add_members(&mut self, group_id: &[u8], key_packages: &[u8], devices: &[u8]) -> Result<AddResult, JsError> {
        let r = self.inner.add_members(group_id, &unpack(key_packages)?, devices).map_err(js)?;
        Ok(AddResult { commit: r.commit, welcome: r.welcome })
    }

    pub fn process_welcome(&mut self, welcome: &[u8], expected_group: &[u8], devices: &[u8]) -> Result<(), JsError> {
        self.inner.process_welcome(welcome, expected_group, devices).map_err(js)
    }

    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.encrypt(group_id, plaintext).map_err(js)
    }

    pub fn process_message(&mut self, message: &[u8], expected_group: &[u8]) -> Result<Incoming, JsError> {
        let m = self.inner.process_message(message, expected_group).map_err(js)?;
        Ok(Incoming {
            group_id: m.group_id,
            sender_acc: m.sender_acc.to_vec(),
            sender_dev: m.sender_dev.to_vec(),
            plaintext: m.plaintext.to_vec(),
            epoch: m.epoch,
        })
    }

    pub fn members(&self, group_id: &[u8]) -> Result<Vec<u8>, JsError> {
        let ms = self.inner.members(group_id).map_err(js)?;
        Ok(ms.iter().flat_map(|m| [&m.acc[..], &m.dev, &m.leaf.to_be_bytes(), &m.fingerprint].concat()).collect())
    }

    pub fn drop_group(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        self.inner.drop_group(group_id).map_err(js)
    }

    /// Old device: SPAKE2 with the typed words, then certify the new device and seal the archive key to it, boxed
    /// under the SPAKE2 key.
    pub fn link_approve(&self, words: &str, dev: &[u8], epk: &[u8], device_pk: &[u8], mls_pk: &[u8], msg_a: &[u8]) -> Result<LinkReply, JsError> {
        let r = self.inner.link_approve(words, dev, epk, device_pk, mls_pk, msg_a).map_err(js)?;
        Ok(LinkReply { identity_pk: r.identity_pk.to_vec(), msg_b: r.msg_b, sealed: r.sealed })
    }

    /// Whether this device holds the identity key (only such a device can approve a link).
    pub fn can_link(&self) -> bool {
        self.inner.can_link()
    }

    /// The current archive epoch.
    pub fn arc_epoch(&self) -> u32 {
        self.inner.arc_epoch()
    }

    /// A new archive epoch: `epoch ‖ sealed key` for the server, or empty without a recovery key.
    pub fn arc_rotate(&mut self) -> Result<Vec<u8>, JsError> {
        self.inner.arc_rotate().map_err(js)
    }

    pub fn seal_bundle(&self, chat: &[u8], day: u32, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.seal_bundle(chat, day, plaintext).map_err(js)
    }

    /// The decrypted bundle crosses into JS (the worker merges it); the WASM copy is zeroed on drop.
    pub fn open_bundle(&self, chat: &[u8], day: u32, blob: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.open_bundle(chat, day, blob).map(|p| p.to_vec()).map_err(js)
    }

    pub fn seal_cache(&self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.seal_cache(group_id, plaintext).map_err(js)
    }

    /// The decrypted record crosses into JS (the worker parses it); the WASM copy is zeroed on drop.
    pub fn open_cache(&self, group_id: &[u8], blob: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.open_cache(group_id, blob).map(|p| p.to_vec()).map_err(js)
    }
}

/// A sealed attachment: the per-file key (message content, so it goes into the MLS payload) and the
/// ciphertext for S3.
#[wasm_bindgen]
pub struct SealedFile {
    key: Zeroizing<Vec<u8>>,
    ct: Vec<u8>,
}

#[wasm_bindgen]
impl SealedFile {
    /// Moves the 32-byte file key out; a second call returns an empty array.
    pub fn take_key(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.key)
    }
    /// Moves the ciphertext out (no clone of up to 25 MiB in WASM memory); a second call returns an empty array.
    pub fn take_ct(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.ct)
    }
}

#[wasm_bindgen]
pub fn seal_file(plaintext: &[u8]) -> Result<SealedFile, JsError> {
    let (key, ct) = crate::file::seal(plaintext).map_err(js)?;
    Ok(SealedFile { key: Zeroizing::new(key.to_vec()), ct })
}

/// The decrypted file crosses into JS (the UI shows it); the WASM copy is zeroed on drop.
#[wasm_bindgen]
pub fn open_file(key: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::file::open(key, sealed).map(|mut p| std::mem::take(&mut *p)).map_err(js)
}

/// A P2P file sealed a chunk at a time. Its key is message content (the MLS manifest), like an attachment's.
#[wasm_bindgen]
pub struct FileSealer {
    inner: crate::file::Sealer,
}

#[wasm_bindgen]
impl FileSealer {
    #[wasm_bindgen(constructor)]
    pub fn new(len: u32) -> Result<FileSealer, JsError> {
        Ok(FileSealer { inner: crate::file::Sealer::new(len as usize).map_err(js)? })
    }
    pub fn key(&self) -> Vec<u8> {
        self.inner.key().to_vec()
    }
    pub fn chunks(&self) -> u32 {
        self.inner.chunks() as u32
    }
    pub fn push(&mut self, pt: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.push(pt).map_err(js)
    }
}

/// One piece's padded plaintext (it crosses into JS for the download; the WASM copy is zeroed on drop).
#[wasm_bindgen]
pub fn open_piece(key: &[u8], header: &[u8], i: u32, n: u32, piece: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::file::open_piece(key, header, i as usize, n as usize, piece).map(|mut p| std::mem::take(&mut *p)).map_err(js)
}

#[wasm_bindgen]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    crate::file::sha256(data).to_vec()
}

/// The 60-digit safety number of two accounts; `bad_input` for one account twice or a key that isn't 32 bytes.
#[wasm_bindgen]
pub fn safety_number(acc_a: &[u8], ik_a: &[u8], acc_b: &[u8], ik_b: &[u8]) -> Result<String, JsError> {
    let id = |b: &[u8]| -> Result<crate::account::Id, JsError> { b.try_into().map_err(|_| js(KcoreError::BadInput)) };
    crate::account::safety_number(&id(acc_a)?, ik_a, &id(acc_b)?, ik_b).map_err(js)
}
