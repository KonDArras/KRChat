//! History bundles and their epoch keys.
//!
//! Epoch 0 is the account's archive key (it is in the recovery backup). A rotation makes a random key for the next
//! epoch; new bundles use the newest one. Each rotated key is HPKE-sealed to the account's recovery key, an X25519 key
//! pair derived from the 24 words, so recovery opens every epoch. The ring and the recovery public key travel to a
//! linked device inside the link seal. A removed device keeps only the epochs it saw.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType};
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroizing;

use crate::account::{self, Id, ID_LEN};
use crate::core::{internal, random, Client, KcoreError};

type R<T> = Result<T, KcoreError>;

const BUNDLE_LABEL: &[u8] = b"kara/archive/v1";
const BUNDLE_VERSION: u8 = 1;
const ARK_LABEL: &[u8] = b"kara/arc-key/v1";
const RECOVERY_LABEL: &[u8] = b"kara/arc-recovery/v1";
const NONCE_LEN: usize = 24;
/// Bundle plaintext is `len u32 ‖ data ‖ zeros` up to a multiple of this, so the server learns a chat's day volume
/// only in 1 KiB steps.
const PAD: usize = 1024;
/// Epoch numbers stay below the server's cap (backend/lib/arc.ts MAX_EPOCH), so a planted sealed key can't make
/// the next rotation one the server refuses, or overflow.
const MAX_EPOCH: u32 = 1 << 20;
/// Older epochs than this many are dropped on rotation (they protect bundles that expired long ago).
const MAX_EPOCHS: usize = 32;
const HPKE: HpkeConfig = HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);

/// The rotated epoch keys (epoch ≥ 1, ascending) and the recovery public key, if this account has one.
/// Holds secrets: no `Debug`.
#[derive(Default)]
pub(crate) struct Ring {
    pub(crate) rpk: Option<[u8; 32]>,
    pub(crate) epochs: Vec<(u32, Zeroizing<[u8; 32]>)>,
}

impl Ring {
    /// `has_rpk u8 ‖ rpk32 (zeros if none) ‖ count u32 ‖ (epoch u32 ‖ key32)*`
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.rpk.is_some()));
        out.extend_from_slice(&self.rpk.unwrap_or([0; 32]));
        out.extend_from_slice(&(self.epochs.len() as u32).to_be_bytes());
        for (e, k) in &self.epochs {
            out.extend_from_slice(&e.to_be_bytes());
            out.extend_from_slice(k.as_ref());
        }
    }

    pub(crate) fn encoded_len(&self) -> usize {
        1 + 32 + 4 + self.epochs.len() * 36
    }

    pub(crate) fn decode(rest: &mut &[u8]) -> R<Self> {
        let take = |rest: &mut &[u8], n: usize| -> R<Vec<u8>> {
            if rest.len() < n {
                return Err(KcoreError::BadInput);
            }
            let (a, b) = rest.split_at(n);
            *rest = b;
            Ok(a.to_vec())
        };
        let flag = take(rest, 1)?[0];
        let mut rpk = [0u8; 32];
        rpk.copy_from_slice(&take(rest, 32)?);
        let rpk = match flag {
            0 => None,
            1 => Some(rpk),
            _ => return Err(KcoreError::BadInput),
        };
        let n = u32::from_be_bytes(take(rest, 4)?.try_into().map_err(internal)?) as usize;
        if n > MAX_EPOCHS {
            return Err(KcoreError::BadInput);
        }
        // Room for one more, so `insert` never reallocates and leaves key copies in a freed buffer.
        let mut epochs: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::with_capacity(MAX_EPOCHS + 1);
        for _ in 0..n {
            let e = u32::from_be_bytes(take(rest, 4)?.try_into().map_err(internal)?);
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&Zeroizing::new(take(rest, 32)?));
            if e == 0 || epochs.last().is_some_and(|(p, _)| *p >= e) {
                return Err(KcoreError::BadInput); // ascending, epoch 0 is the archive key
            }
            epochs.push((e, k));
        }
        Ok(Self { rpk, epochs })
    }

    fn insert(&mut self, epoch: u32, key: Zeroizing<[u8; 32]>) {
        if epoch == 0 || self.epochs.iter().any(|(e, _)| *e == epoch) {
            return;
        }
        if self.epochs.capacity() == 0 {
            self.epochs.reserve_exact(MAX_EPOCHS + 1); // no keys yet, so nothing is left behind; never grows again
        }
        self.epochs.push((epoch, key));
        self.epochs.sort_by_key(|(e, _)| *e);
        let extra = self.epochs.len().saturating_sub(MAX_EPOCHS);
        self.epochs.drain(..extra);
    }
}

/// The recovery key pair from the words' entropy: `(private, public)`.
pub(crate) fn recovery_keys(entropy: &[u8; 32]) -> R<(Zeroizing<Vec<u8>>, [u8; 32])> {
    let ikm = account::hkdf32(entropy, RECOVERY_LABEL)?;
    let kp = OpenMlsRustCrypto::default().crypto().derive_hpke_keypair(HPKE, ikm.as_ref()).map_err(internal)?;
    let pk: [u8; 32] = kp.public.as_slice().try_into().map_err(internal)?;
    Ok((Zeroizing::new(kp.private.as_ref().to_vec()), pk))
}

fn ark_aad(acc: &Id, epoch: u32) -> Vec<u8> {
    [ARK_LABEL, acc, &epoch.to_be_bytes()].concat()
}

/// Opens `epoch u32 ‖ HPKE ciphertext` records sealed to the recovery key. A record that doesn't open is skipped,
/// and so is every record of an epoch listed twice (the server doesn't get to pick one). The server alone can't
/// forge a record (it never sees the recovery public key); a device that held the ring can.
pub(crate) fn open_arks(ring: &mut Ring, acc: &Id, sk: &[u8], records: &[Vec<u8>]) {
    let crypto = OpenMlsRustCrypto::default();
    let epoch_of = |r: &Vec<u8>| r.split_first_chunk::<4>().map(|(e, _)| u32::from_be_bytes(*e));
    for r in records {
        let Some((e, ct)) = r.split_first_chunk::<4>() else { continue };
        let epoch = u32::from_be_bytes(*e);
        if epoch >= MAX_EPOCH || records.iter().filter(|x| epoch_of(x) == Some(epoch)).count() > 1 {
            continue;
        }
        let Ok(ct) = HpkeCiphertext::tls_deserialize_exact(ct) else { continue };
        let Ok(key) = crypto.crypto().hpke_open(HPKE, &ct, sk, ARK_LABEL, &ark_aad(acc, epoch)) else { continue };
        let key = Zeroizing::new(key);
        if key.len() == 32 {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&key);
            ring.insert(epoch, k);
        }
    }
}

fn bundle_aad(acc: &Id, chat: &[u8], day: u32, epoch: u32) -> Vec<u8> {
    [&[BUNDLE_VERSION][..], BUNDLE_LABEL, acc, chat, &day.to_be_bytes(), &epoch.to_be_bytes()].concat()
}

/// A UTC day as yyyymmdd, loosely checked (the server checks it exactly).
fn day_ok(day: u32) -> bool {
    (20_000_101..=29_991_231).contains(&day)
}

impl Client {
    fn epoch_key(&self, epoch: u32) -> R<Zeroizing<[u8; 32]>> {
        let base: &[u8; 32] = if epoch == 0 {
            self.archive_key()
        } else {
            &self.ring.epochs.iter().find(|(e, _)| *e == epoch).ok_or(KcoreError::DecryptFailed)?.1
        };
        account::hkdf32(base, BUNDLE_LABEL)
    }

    fn current_epoch(&self) -> u32 {
        self.ring.epochs.last().map_or(0, |(e, _)| *e)
    }

    /// The current epoch (0 until the first rotation).
    pub fn arc_epoch(&self) -> u32 {
        self.current_epoch()
    }

    /// A new epoch key for the bundles written from now on. Returns `epoch u32 ‖ HPKE(recovery key)` for the server,
    /// or an empty vector when this account has no recovery key yet (made before history bundles).
    pub fn arc_rotate(&mut self) -> R<Vec<u8>> {
        let epoch = self.current_epoch().checked_add(1).ok_or(KcoreError::Internal)?;
        let key = random::<32>()?;
        let sealed = match self.ring.rpk {
            Some(rpk) => {
                let ct = OpenMlsRustCrypto::default()
                    .crypto()
                    .hpke_seal(HPKE, &rpk, ARK_LABEL, &ark_aad(self.account_id(), epoch), key.as_ref())
                    .map_err(internal)?;
                [&epoch.to_be_bytes()[..], &ct.tls_serialize_detached().map_err(internal)?].concat()
            }
            None => Vec::new(),
        };
        self.ring.insert(epoch, key);
        Ok(sealed)
    }

    /// `0x01 ‖ epoch u32 ‖ nonce24 ‖ XChaCha20-Poly1305` under the current epoch,
    /// AAD version ‖ label ‖ acc ‖ chat ‖ day ‖ epoch.
    pub fn seal_bundle(&self, chat: &[u8], day: u32, plaintext: &[u8]) -> R<Vec<u8>> {
        if chat.len() != ID_LEN || !day_ok(day) {
            return Err(KcoreError::BadInput);
        }
        let epoch = self.current_epoch();
        let n = u32::try_from(plaintext.len()).map_err(|_| KcoreError::BadInput)?;
        let target = (4 + plaintext.len()).div_ceil(PAD) * PAD;
        let mut padded = Zeroizing::new(Vec::with_capacity(target));
        padded.extend_from_slice(&n.to_be_bytes());
        padded.extend_from_slice(plaintext);
        padded.resize(target, 0);
        let nonce = random::<NONCE_LEN>()?;
        let ct = XChaCha20Poly1305::new(self.epoch_key(epoch)?.as_ref().into())
            .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: &padded, aad: &bundle_aad(self.account_id(), chat, day, epoch) })
            .map_err(internal)?;
        Ok([&[BUNDLE_VERSION][..], &epoch.to_be_bytes(), nonce.as_ref(), &ct].concat())
    }

    /// A bundle of another chat, day or account, an epoch this device doesn't hold, or altered bytes: `DecryptFailed`.
    pub fn open_bundle(&self, chat: &[u8], day: u32, blob: &[u8]) -> R<Zeroizing<Vec<u8>>> {
        if chat.len() != ID_LEN || !day_ok(day) || blob.len() < 1 + 4 + NONCE_LEN + 16 || blob[0] != BUNDLE_VERSION {
            return Err(KcoreError::BadInput);
        }
        let epoch = u32::from_be_bytes(blob[1..5].try_into().map_err(internal)?);
        let (nonce, ct) = blob[5..].split_at(NONCE_LEN);
        let padded = Zeroizing::new(
            XChaCha20Poly1305::new(self.epoch_key(epoch)?.as_ref().into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &bundle_aad(self.account_id(), chat, day, epoch) })
                .map_err(|_| KcoreError::DecryptFailed)?,
        );
        let (n, rest) = padded.split_first_chunk::<4>().ok_or(KcoreError::DecryptFailed)?;
        let n = u32::from_be_bytes(*n) as usize;
        if n > rest.len() || rest[n..].iter().any(|b| *b != 0) {
            return Err(KcoreError::DecryptFailed);
        }
        Ok(Zeroizing::new(rest[..n].to_vec()))
    }
}
