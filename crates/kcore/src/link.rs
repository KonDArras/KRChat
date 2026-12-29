//! Second device by 4 words (I37, I37a). The new device shows 4 BIP39 words (and a QR of
//! them). Word 1 is the nameplate the server files the offer under; all 4 are the SPAKE2 password, so the server,
//! which sees the nameplate, gets one online guess at the other 33 bits per attempt and never anything to test offline.
//!
//! New device: `start` makes its device key, MLS key and an ephemeral HPKE key pair, and starts SPAKE2 as A with
//! idA = SHA-256(label ‖ nameplate ‖ epk ‖ device_pk ‖ mls_pk): a swapped key gives the two sides different keys.
//! Old device: `Client::link_approve` rebuilds idA from what it received, finishes SPAKE2, certifies the new device's
//! keys with the identity key and HPKE-seals the archive key and epoch ring to epk, then boxes cert ‖
//! sealed under the SPAKE2 key: the certificate never travels in clear, so a server that swapped in its own keys gets
//! no certificate for them. It can't tell wrong words; the new device can't open the box and starts again.
//! New device: `LinkPending::finish` (once: the SPAKE2 state is consumed) opens the box, the archive key and checks
//! the certificate; it becomes a client holding a certificate but no identity private key.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType, HpkePrivateKey};
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::account::{self, Id, ID_LEN};
use crate::archive::Ring;
use crate::bip39;
use crate::core::{internal, random, Client, DeviceKeys, KcoreError};

type R<T> = Result<T, KcoreError>;

const LINK_INFO: &[u8] = b"kara/link/v1";
const PW_LABEL: &[u8] = b"kara/link/v1/pw";
const ID_A_LABEL: &[u8] = b"kara/link/v1/A";
const ID_B: &[u8] = b"kara/link/v1/B";
const REPLY_LABEL: &[u8] = b"kara/link/v1/reply";
const WORDS: usize = 4;
/// SPAKE2 messages (Ed25519 group): a side byte and a point.
pub const MSG_LEN: usize = 33;
const NONCE_LEN: usize = 24;
const CERT_LEN: usize = 64;
const MAX_INPUT: usize = 128;
const HPKE: HpkeConfig = HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);

/// What the new device keeps (in worker memory only) until the reply comes. Holds secrets: no `Debug`.
pub struct LinkPending {
    keys: DeviceKeys,
    hpke_sk: HpkePrivateKey,
    nameplate: u16,
    spake: Spake2<Ed25519Group>,
}

/// What the new device shows (`words`) and sends to the server (the rest).
pub struct LinkOffer {
    pub words: Zeroizing<String>,
    /// Word 1's index (0..2047): the server files the offer under it.
    pub nameplate: u16,
    /// A random poll secret: the server keeps its hash, so only this device can fetch the reply.
    pub poll: [u8; 16],
    pub epk: Vec<u8>,
    pub device_pk: [u8; 32],
    pub mls_pk: Vec<u8>,
    pub msg_a: Vec<u8>,
}

/// The old device's answer: its SPAKE2 message and the box (cert ‖ HPKE-sealed archive key) under the SPAKE2 key.
pub struct LinkReply {
    pub identity_pk: [u8; 32],
    pub msg_b: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// 4 list words (case and extra spaces don't matter) → their indices; anything else is `BadCode`.
fn parse(words: &str) -> R<[u16; WORDS]> {
    if words.len() > MAX_INPUT {
        return Err(KcoreError::BadCode);
    }
    let lower = Zeroizing::new(words.trim().to_lowercase());
    let mut out = [0u16; WORDS];
    let mut n = 0;
    for w in lower.split_whitespace() {
        if n == WORDS {
            return Err(KcoreError::BadCode);
        }
        out[n] = bip39::index_of(w).ok_or(KcoreError::BadCode)?;
        n += 1;
    }
    if n != WORDS {
        return Err(KcoreError::BadCode);
    }
    Ok(out)
}

fn password(idx: &[u16; WORDS]) -> Password {
    let mut pw = Zeroizing::new(PW_LABEL.to_vec());
    for i in idx {
        pw.extend_from_slice(&i.to_be_bytes());
    }
    // ponytail: spake2 0.4 keeps the password, its scalar and the ephemeral scalar un-zeroized (Password is Clone too);
    // worker memory, minutes at most. Upgrade when a release zeroizes them.
    Password::new(pw.as_slice())
}

fn id_a(nameplate: u16, epk: &[u8], device_pk: &[u8], mls_pk: &[u8]) -> Identity {
    let h = Sha256::new().chain_update(ID_A_LABEL).chain_update(nameplate.to_be_bytes()).chain_update(epk).chain_update(device_pk).chain_update(mls_pk).finalize();
    Identity::new(&h)
}

/// The nameplate of typed or scanned words (what the old device asks the server for). Checks all 4 words first (I37a).
pub fn lookup_of(words: &str) -> R<u16> {
    Ok(parse(words)?[0])
}

fn hpke_aad(acc: &Id, dev: &Id, nameplate: u16) -> Vec<u8> {
    [LINK_INFO, acc, dev, &nameplate.to_be_bytes()].concat()
}

fn box_aad(nameplate: u16, acc: &Id, dev: &Id, identity_pk: &[u8; 32]) -> Vec<u8> {
    [REPLY_LABEL, &nameplate.to_be_bytes(), acc, dev, identity_pk].concat()
}

fn box_cipher(k: &[u8]) -> R<XChaCha20Poly1305> {
    let key = account::hkdf32(k, REPLY_LABEL)?;
    Ok(XChaCha20Poly1305::new(key.as_ref().into()))
}

/// New device, step 1.
pub fn start() -> R<(LinkPending, LinkOffer)> {
    let keys = DeviceKeys::new()?;
    let crypto = OpenMlsRustCrypto::default();
    let kp = crypto.crypto().derive_hpke_keypair(HPKE, random::<32>()?.as_ref()).map_err(internal)?;
    let raw = random::<{ 2 * WORDS }>()?;
    let mut idx = [0u16; WORDS];
    for (i, c) in raw.chunks(2).enumerate() {
        idx[i] = u16::from_be_bytes([c[0], c[1]]) & 0x7ff; // 2048 divides 65536: uniform
    }
    let list: Vec<&str> = bip39::WORDLIST.lines().collect();
    let words = Zeroizing::new(idx.iter().map(|i| list[*i as usize]).collect::<Vec<_>>().join(" "));
    let nameplate = idx[0];
    let device_pk = keys.device.verifying_key().to_bytes();
    let mls_pk = keys.signer.public().to_vec();
    let (spake, msg_a) = Spake2::<Ed25519Group>::start_a(&password(&idx), &id_a(nameplate, &kp.public, &device_pk, &mls_pk), &Identity::new(ID_B));
    idx.fill(0);
    let offer = LinkOffer { words, nameplate, poll: *random::<16>()?, epk: kp.public.clone(), device_pk, mls_pk, msg_a };
    Ok((LinkPending { keys, hpke_sk: kp.private, nameplate, spake }, offer))
}

impl Client {
    /// Old device: finishes SPAKE2 with the typed words over the offer as received, certifies the new device (`dev`,
    /// chosen by the server), seals the archive key to it and boxes both under the SPAKE2 key. Only a device holding
    /// the identity key can approve (`Policy` otherwise). Wrong words are not detected here: the box won't open there.
    pub fn link_approve(&self, words: &str, dev: &[u8], epk: &[u8], device_pk: &[u8], mls_pk: &[u8], msg_a: &[u8]) -> R<LinkReply> {
        let identity = self.identity()?;
        let dev: Id = dev.try_into().map_err(|_| KcoreError::BadInput)?;
        if device_pk.len() != 32 || mls_pk.len() != 32 || epk.len() != 32 || msg_a.len() != MSG_LEN || dev == *self.device_id() {
            return Err(KcoreError::BadInput);
        }
        let mut idx = parse(words)?;
        let nameplate = idx[0];
        let (spake, msg_b) = Spake2::<Ed25519Group>::start_b(&password(&idx), &id_a(nameplate, epk, device_pk, mls_pk), &Identity::new(ID_B));
        idx.fill(0);
        let k = Zeroizing::new(spake.finish(msg_a).map_err(|_| KcoreError::BadInput)?);
        let acc = *self.account_id();
        let identity_pk = identity.verifying_key().to_bytes();
        use ed25519_dalek::Signer as _;
        let cert = identity.sign(&account::cert_message(&acc, &dev, device_pk, mls_pk)).to_bytes();
        // archive_key ‖ ring: the new device reads every epoch's bundles and can rotate later.
        let mut plain = Zeroizing::new(Vec::with_capacity(32 + self.ring.encoded_len()));
        plain.extend_from_slice(self.archive_key());
        self.ring.encode(&mut plain);
        let crypto = OpenMlsRustCrypto::default();
        let ct = crypto
            .crypto()
            .hpke_seal(HPKE, epk, LINK_INFO, &hpke_aad(&acc, &dev, nameplate), &plain)
            .map_err(|_| KcoreError::BadInput)?;
        let inner = [&cert[..], &ct.tls_serialize_detached().map_err(internal)?].concat();
        let nonce = random::<NONCE_LEN>()?;
        let boxed = box_cipher(&k)?
            .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: &inner, aad: &box_aad(nameplate, &acc, &dev, &identity_pk) })
            .map_err(internal)?;
        Ok(LinkReply { identity_pk, msg_b, sealed: [nonce.as_ref(), &boxed].concat() })
    }
}

impl LinkPending {
    /// New device, last step: the box must open under the SPAKE2 key (so the words were typed into the device that
    /// sent it, over the keys this device offered); then the archive key is opened and the certificate checked.
    pub fn finish(self, acc: &[u8], dev: &[u8], identity_pk: &[u8], msg_b: &[u8], sealed: &[u8]) -> R<Client> {
        let acc: Id = acc.try_into().map_err(|_| KcoreError::BadInput)?;
        let dev: Id = dev.try_into().map_err(|_| KcoreError::BadInput)?;
        let identity_pk: [u8; 32] = identity_pk.try_into().map_err(|_| KcoreError::BadInput)?;
        if msg_b.len() != MSG_LEN || sealed.len() < NONCE_LEN {
            return Err(KcoreError::BadInput);
        }
        let k = Zeroizing::new(self.spake.finish(msg_b).map_err(|_| KcoreError::Policy)?);
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let inner = Zeroizing::new(
            box_cipher(&k)?
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &box_aad(self.nameplate, &acc, &dev, &identity_pk) })
                .map_err(|_| KcoreError::Policy)?,
        );
        if inner.len() < CERT_LEN {
            return Err(KcoreError::Policy);
        }
        let (cert, hpke) = inner.split_at(CERT_LEN);
        let cert: [u8; CERT_LEN] = cert.try_into().map_err(internal)?;
        let ct = HpkeCiphertext::tls_deserialize_exact(hpke).map_err(|_| KcoreError::Policy)?; // inside the authenticated box
        let crypto = OpenMlsRustCrypto::default();
        let key = Zeroizing::new(
            crypto
                .crypto()
                .hpke_open(HPKE, &ct, self.hpke_sk.as_ref(), LINK_INFO, &hpke_aad(&acc, &dev, self.nameplate))
                .map_err(|_| KcoreError::DecryptFailed)?,
        );
        if key.len() < 32 {
            return Err(KcoreError::DecryptFailed);
        }
        let mut archive_key = Zeroizing::new([0u8; 32]);
        archive_key.copy_from_slice(&key[..32]);
        let mut rest = &key[32..];
        let ring = Ring::decode(&mut rest).map_err(|_| KcoreError::DecryptFailed)?;
        if !rest.is_empty() {
            return Err(KcoreError::DecryptFailed);
        }
        // assemble checks the certificate under identity_pk for these keys (Policy otherwise).
        let mut c = Client::assemble(acc, dev, None, identity_pk, Some(cert), self.keys, archive_key)?;
        c.ring = ring;
        Ok(c)
    }
}

const _: () = assert!(ID_LEN == 16 && WORDS * 11 == 44);
