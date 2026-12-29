//! BIP39 English mnemonic for 256-bit entropy: 24 words, 8-bit SHA-256 checksum (no bip39 crate).
//! Encoding only; the BIP39 seed (PBKDF2) is not used, the entropy itself is the recovery secret.

use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::core::KcoreError;

/// The official BIP39 English list, pinned by a SHA-256 test.
pub const WORDLIST: &str = include_str!("bip39_english.txt");
const WORDS: usize = 24;
/// Generous cap on typed input (24 x 8 letters plus whitespace).
const MAX_INPUT: usize = 1024;

fn bit(buf: &[u8], i: usize) -> usize {
    usize::from((buf[i / 8] >> (7 - i % 8)) & 1)
}

pub fn encode(entropy: &[u8; 32]) -> Zeroizing<String> {
    let list: Vec<&str> = WORDLIST.lines().collect();
    let mut buf = Zeroizing::new([0u8; 33]);
    buf[..32].copy_from_slice(entropy);
    buf[32] = Sha256::digest(entropy)[0];
    let mut out = Zeroizing::new(String::with_capacity(WORDS * 9));
    for w in 0..WORDS {
        let idx = (0..11).fold(0, |acc, b| (acc << 1) | bit(buf.as_ref(), 11 * w + b));
        if w > 0 {
            out.push(' ');
        }
        out.push_str(list[idx]);
    }
    out
}

/// Scans the whole list so the time doesn't depend on which word matched.
pub(crate) fn index_of(word: &str) -> Option<u16> {
    let mut idx = 0u16;
    let mut found = Choice::from(0);
    for (i, cand) in (0u16..).zip(WORDLIST.lines()) {
        let eq = cand.as_bytes().ct_eq(word.as_bytes());
        idx.conditional_assign(&i, eq);
        found |= eq;
    }
    bool::from(found).then_some(idx)
}

/// Input is trimmed, lowercased and split on whitespace. Unknown word, wrong count or bad checksum: `BadCode`.
pub fn decode(words: &str) -> Result<Zeroizing<[u8; 32]>, KcoreError> {
    if words.len() > MAX_INPUT {
        return Err(KcoreError::BadCode);
    }
    let lower = Zeroizing::new(words.trim().to_lowercase());
    let mut buf = Zeroizing::new([0u8; 33]);
    let mut count = 0;
    for (w, word) in lower.split_whitespace().enumerate() {
        if w >= WORDS {
            return Err(KcoreError::BadCode);
        }
        let idx = index_of(word).ok_or(KcoreError::BadCode)?;
        for b in 0..11 {
            let i = 11 * w + b;
            buf[i / 8] |= (((idx >> (10 - b)) & 1) as u8) << (7 - i % 8);
        }
        count = w + 1;
    }
    if count != WORDS {
        return Err(KcoreError::BadCode);
    }
    let mut entropy = Zeroizing::new([0u8; 32]);
    entropy.copy_from_slice(&buf[..32]);
    if !bool::from(Sha256::digest(entropy.as_ref())[0].ct_eq(&buf[32])) {
        return Err(KcoreError::BadCode);
    }
    Ok(entropy)
}
