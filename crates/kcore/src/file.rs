//! Attachments: a random key per file and chunked XChaCha20-Poly1305 (STREAM).
//!
//! Layout `0x01 ‖ prefix19 ‖ chunk*`. Plaintext is cut into 1 MiB chunks; chunk `i` is sealed under
//! `HKDF(file key, "kara/attach/v1")` with nonce `prefix ‖ i u32 ‖ last u8` and the same index and flag in the AAD, so
//! a chunk can't be dropped or moved and the file can't be cut short or extended. The key is message content: it rides
//! inside the MLS message, so it crosses into the worker as decrypted text does, and never reaches the UI.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::account;
use crate::core::{internal, random, KcoreError};

type R<T> = Result<T, KcoreError>;

const LABEL: &[u8] = b"kara/attach/v1";
const VERSION: u8 = 1;
const PREFIX: usize = 19;
const TAG: usize = 16;
pub const CHUNK: usize = 1 << 20;
/// 25 MiB of plaintext; the server's size cap allows this plus the overhead.
pub const MAX_FILE: usize = 25 << 20;

/// Padmé (PURBs, Nikitin et al. 2019): a length rounded up so it leaks O(log log n) bits, at most 12% bigger. Padding
/// hides which known file (a meme, a public PDF) an exact size would give away. `padme(MAX_FILE) == MAX_FILE`.
pub fn padme(n: usize) -> usize {
    if n < 2 {
        return n;
    }
    let e = n.ilog2(); // ≥ 1
    let s = e.ilog2() + 1;
    let mask = (1usize << (e - s)) - 1;
    (n + mask) & !mask
}

/// Ciphertext length for a plaintext length, after padding (what the server is asked to accept).
pub fn sealed_len(n: usize) -> usize {
    let p = padme(n);
    1 + PREFIX + p + p.div_ceil(CHUNK).max(1) * TAG
}

fn nonce(prefix: &[u8], i: u32, last: bool) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..PREFIX].copy_from_slice(prefix);
    n[PREFIX..PREFIX + 4].copy_from_slice(&i.to_be_bytes());
    n[23] = u8::from(last);
    n
}

/// AAD `label ‖ i u32 ‖ last u8` (kcore rules: the chunk index and last flag are bound in the AAD as well).
fn aad(i: u32, last: bool) -> Vec<u8> {
    [LABEL, &i.to_be_bytes(), &[u8::from(last)]].concat()
}

fn cipher(key: &[u8; 32]) -> R<XChaCha20Poly1305> {
    Ok(XChaCha20Poly1305::new(account::hkdf32(key, LABEL)?.as_ref().into()))
}

/// A new file key and the sealed file. The plaintext is padded with zeros to `padme(len)`; the true length rides in the
/// MLS message (`f.s`) and the worker trims the opened bytes to it.
pub fn seal(data: &[u8]) -> R<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    if data.len() > MAX_FILE {
        return Err(KcoreError::BadInput);
    }
    let p = padme(data.len());
    let key = random::<32>()?;
    let prefix = random::<PREFIX>()?;
    let aead = cipher(&key)?;
    let mut out = Vec::with_capacity(sealed_len(data.len()));
    out.push(VERSION);
    out.extend_from_slice(prefix.as_ref());
    let n = p.div_ceil(CHUNK).max(1);
    // Chunks come straight from `data`; only the one that reaches past its end is copied and zero-padded (iPhone
    // memory: no full padded copy of a 25 MiB file).
    let mut tail = Zeroizing::new(Vec::new());
    for i in 0..n {
        let (lo, hi) = ((i * CHUNK).min(p), ((i + 1) * CHUNK).min(p));
        let part: &[u8] = if hi <= data.len() {
            &data[lo..hi]
        } else {
            tail.clear();
            tail.extend_from_slice(&data[lo.min(data.len())..]);
            tail.resize(hi - lo, 0);
            &tail
        };
        let (idx, last) = (i as u32, i + 1 == n);
        let ct = aead
            .encrypt(XNonce::from_slice(&nonce(prefix.as_ref(), idx, last)), Payload { msg: part, aad: &aad(idx, last) })
            .map_err(internal)?;
        out.extend_from_slice(&ct);
    }
    Ok((key, out))
}

/// The padded plaintext, or `DecryptFailed` for a wrong key or any change to the bytes (including a cut or an extension).
pub fn open(key: &[u8], sealed: &[u8]) -> R<Zeroizing<Vec<u8>>> {
    let key: &[u8; 32] = key.try_into().map_err(|_| KcoreError::BadInput)?;
    if sealed.len() < 1 + PREFIX + TAG || sealed[0] != VERSION || sealed.len() > sealed_len(MAX_FILE) {
        return Err(KcoreError::BadInput);
    }
    let (prefix, body) = sealed[1..].split_at(PREFIX);
    let aead = cipher(key)?;
    let parts: Vec<&[u8]> = body.chunks(CHUNK + TAG).collect();
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    for (i, part) in parts.iter().enumerate() {
        let (idx, last) = (i as u32, i + 1 == parts.len());
        let pt = aead
            .decrypt(XNonce::from_slice(&nonce(prefix, idx, last)), Payload { msg: part, aad: &aad(idx, last) })
            .map_err(|_| KcoreError::DecryptFailed)?;
        out.extend_from_slice(&Zeroizing::new(pt));
    }
    Ok(out)
}

/// P2P files: up to 2 GiB, too big to seal in one call, so they are sealed a chunk at a time in the same
/// format. Piece `i` is sealed chunk `i`; piece 0 starts with the header `0x01 ‖ prefix`, so the pieces joined are
/// exactly what `seal` makes (same padding, same nonces, same AAD).
pub const MAX_P2P: usize = 2 << 30;
pub const HEADER: usize = 1 + PREFIX;

/// How many pieces a file of `len` bytes has (after padding).
pub fn chunks(len: usize) -> usize {
    padme(len).div_ceil(CHUNK).max(1)
}

/// Seals a file one chunk at a time. The chunk index is counted here, never passed in, so no nonce is used twice.
/// Only the zeroized key is kept; the cipher is derived again for each piece, so no subkey outlives a call.
pub struct Sealer {
    key: Zeroizing<[u8; 32]>,
    prefix: Zeroizing<[u8; PREFIX]>,
    len: usize,
    padded: usize,
    n: usize,
    next: usize,
}

impl Sealer {
    pub fn new(len: usize) -> R<Self> {
        if len > MAX_P2P {
            return Err(KcoreError::BadInput);
        }
        Ok(Self { key: random::<32>()?, prefix: random::<PREFIX>()?, len, padded: padme(len), n: chunks(len), next: 0 })
    }

    /// The file key: message content (it rides in the MLS manifest).
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn chunks(&self) -> usize {
        self.n
    }

    /// The next piece. `pt` must be exactly that chunk's plaintext (a short middle chunk would shift the file); the end
    /// of the file is zero-padded here up to its padded size.
    pub fn push(&mut self, pt: &[u8]) -> R<Vec<u8>> {
        let i = self.next;
        if i >= self.n || pt.len() != self.len.saturating_sub(i * CHUNK).min(CHUNK) {
            return Err(KcoreError::BadInput);
        }
        let size = (self.padded - i * CHUNK).min(CHUNK);
        let mut buf = Zeroizing::new(Vec::with_capacity(size));
        buf.extend_from_slice(pt);
        buf.resize(size, 0);
        let (idx, last) = (i as u32, i + 1 == self.n);
        let ct = cipher(&self.key)?
            .encrypt(XNonce::from_slice(&nonce(self.prefix.as_ref(), idx, last)), Payload { msg: &buf, aad: &aad(idx, last) })
            .map_err(internal)?;
        self.next += 1;
        if i > 0 {
            return Ok(ct);
        }
        let mut out = Vec::with_capacity(HEADER + ct.len());
        out.push(VERSION);
        out.extend_from_slice(self.prefix.as_ref());
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Opens piece `i` of `n`: `header` is piece 0's first 20 bytes. The last flag binds `n`, so a file can't be cut short.
pub fn open_piece(key: &[u8], header: &[u8], i: usize, n: usize, piece: &[u8]) -> R<Zeroizing<Vec<u8>>> {
    let key: &[u8; 32] = key.try_into().map_err(|_| KcoreError::BadInput)?;
    if header.len() != HEADER || header[0] != VERSION || i >= n || n > chunks(MAX_P2P) {
        return Err(KcoreError::BadInput);
    }
    let ct = if i == 0 { piece.strip_prefix(header).ok_or(KcoreError::DecryptFailed)? } else { piece };
    if ct.len() < TAG || ct.len() > CHUNK + TAG {
        return Err(KcoreError::DecryptFailed);
    }
    let (idx, last) = (i as u32, i + 1 == n);
    let pt = cipher(key)?
        .decrypt(XNonce::from_slice(&nonce(&header[1..], idx, last)), Payload { msg: ct, aad: &aad(idx, last) })
        .map_err(|_| KcoreError::DecryptFailed)?;
    Ok(Zeroizing::new(pt))
}

/// SHA-256 (P2P piece hashes and their root).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}
