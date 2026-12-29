//! Account crypto: device certificate and session messages, the recovery-code backup and the
//! recovery proof. RustCrypto primitives only (Ed25519, HKDF-SHA256, Argon2id, XChaCha20-Poly1305);
//! byte formats are fixed.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::bip39;
use crate::core::{internal, random, KcoreError};

pub const ID_LEN: usize = 16;
pub type Id = [u8; ID_LEN];

const CERT_LABEL: &[u8] = b"kara/devcert/v1";
const SESSION_LABEL: &[u8] = b"kara/session/v1";
const BACKUP_LABEL: &[u8] = b"kara/backup/v1";
const BACKUP_ID_LABEL: &[u8] = b"kara/backup-id/v1";
const BACKUP_AUTH_LABEL: &[u8] = b"kara/backup-auth/v1";

const BACKUP_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
/// acc ‖ identity_sk ‖ archive_key
const BACKUP_PLAIN_LEN: usize = ID_LEN + 32 + 32;
pub const BACKUP_LEN: usize = 1 + SALT_LEN + NONCE_LEN + BACKUP_PLAIN_LEN + 16;
/// Argon2id cost, fixed by BACKUP_VERSION: 64 MiB, 3 passes, 1 lane.
const ARGON_M_KIB: u32 = 65536;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;

pub fn cert_message(acc: &Id, dev: &Id, device_pk: &[u8], mls_pk: &[u8]) -> Vec<u8> {
    [CERT_LABEL, acc, dev, device_pk, mls_pk].concat()
}

pub fn session_message(acc: &Id, dev: &Id, nonce: &[u8; 32]) -> Vec<u8> {
    [SESSION_LABEL, acc, dev, nonce].concat()
}

pub(crate) fn hkdf32(ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, KcoreError> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm).expand(info, out.as_mut()).map_err(internal)?;
    Ok(out)
}

pub fn backup_key(entropy: &[u8; 32], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, KcoreError> {
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(32)).map_err(internal)?;
    // Our own buffer so it is zeroed on drop (argon2's `alloc` buffer is not).
    let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut stretched = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(entropy, salt, stretched.as_mut(), blocks.as_mut_slice())
        .map_err(internal)?;
    hkdf32(stretched.as_ref(), BACKUP_LABEL)
}

fn backup_aad(acc: &Id) -> Vec<u8> {
    [BACKUP_LABEL, acc].concat()
}

/// `0x01 ‖ salt16 ‖ nonce24 ‖ XChaCha20-Poly1305(key, acc ‖ identity_sk ‖ archive_key)`, AAD `"kara/backup/v1" ‖ acc`.
pub fn seal_backup(entropy: &[u8; 32], acc: &Id, identity_sk: &[u8; 32], archive_key: &[u8; 32]) -> Result<Vec<u8>, KcoreError> {
    let salt = random::<SALT_LEN>()?;
    let nonce = random::<NONCE_LEN>()?;
    let key = backup_key(entropy, salt.as_ref())?;
    let plain = Zeroizing::new([&acc[..], identity_sk, archive_key].concat());
    let ct = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(XNonce::from_slice(nonce.as_ref()), Payload { msg: &plain, aad: &backup_aad(acc) })
        .map_err(internal)?;
    Ok([&[BACKUP_VERSION][..], salt.as_ref(), nonce.as_ref(), &ct].concat())
}

pub struct BackupSecrets {
    pub identity_sk: Zeroizing<[u8; 32]>,
    pub archive_key: Zeroizing<[u8; 32]>,
}

/// Wrong length or version: `BadInput`. Wrong code, other account or altered bytes: `DecryptFailed`.
/// The account binding is the AAD alone; the `acc` copy inside the plaintext is not trusted.
pub fn open_backup(entropy: &[u8; 32], blob: &[u8], acc: &Id) -> Result<BackupSecrets, KcoreError> {
    if blob.len() != BACKUP_LEN || blob[0] != BACKUP_VERSION {
        return Err(KcoreError::BadInput);
    }
    let (salt, rest) = blob[1..].split_at(SALT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let key = backup_key(entropy, salt)?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &backup_aad(acc) })
            .map_err(|_| KcoreError::DecryptFailed)?,
    );
    let mut s = BackupSecrets { identity_sk: Zeroizing::new([0; 32]), archive_key: Zeroizing::new([0; 32]) };
    s.identity_sk.copy_from_slice(&plain[ID_LEN..ID_LEN + 32]);
    s.archive_key.copy_from_slice(&plain[ID_LEN + 32..]);
    Ok(s)
}

/// What the server stores to find the backup (`backup_id`) and to release it (SHA-256 of `backup_auth`).
pub struct RecoveryProof {
    pub backup_id: Vec<u8>,
    pub backup_auth: Vec<u8>,
}

pub fn proof_from_entropy(entropy: &[u8; 32]) -> Result<RecoveryProof, KcoreError> {
    Ok(RecoveryProof {
        backup_id: hkdf32(entropy, BACKUP_ID_LABEL)?.to_vec(),
        backup_auth: hkdf32(entropy, BACKUP_AUTH_LABEL)?.to_vec(),
    })
}

/// `bad_code` if the words don't parse; no Argon2 here, the proof is cheap on purpose (server-side rate limits).
pub fn recovery_proof(words: &str) -> Result<RecoveryProof, KcoreError> {
    proof_from_entropy(&*bip39::decode(words)?)
}

const SAFETY_LABEL: &[u8] = b"kara/safety/v1";

/// Safety number: 60 digits two people compare out of band, to catch an identity key the server swapped at
/// first contact. Each side is SHA-256(label ‖ acc ‖ identity_pk); its first 30 bytes, as six 40-bit big-endian chunks
/// mod 100000, give 30 digits (about 99.7 bits). The sides are ordered by account id so both people see the same digits.
pub fn safety_number(acc_a: &Id, ik_a: &[u8], acc_b: &Id, ik_b: &[u8]) -> Result<String, KcoreError> {
    if acc_a == acc_b || ik_a.len() != 32 || ik_b.len() != 32 {
        return Err(KcoreError::BadInput);
    }
    let side = |acc: &Id, ik: &[u8]| {
        use sha2::Digest;
        let h = Sha256::new().chain_update(SAFETY_LABEL).chain_update(acc).chain_update(ik).finalize();
        h[..30].chunks(5).map(|c| format!("{:05}", c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) % 100_000)).collect::<String>()
    };
    let (a, b) = (side(acc_a, ik_a), side(acc_b, ik_b));
    Ok(if acc_a < acc_b { a + &b } else { b + &a })
}
