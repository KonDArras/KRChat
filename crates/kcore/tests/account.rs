use std::time::Instant;

use ed25519_dalek::{Signature, VerifyingKey};
use kcore::account::{self, backup_key, cert_message, recovery_proof, session_message, BACKUP_LEN};
use kcore::bip39;
use kcore::core::{Client, KcoreError, NewAccount};
use sha2::{Digest, Sha256};

const ACC: [u8; 16] = [0xa1; 16];
const DEV: [u8; 16] = [0xd1; 16];
const DEV2: [u8; 16] = [0xd2; 16];
const ZERO_WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn err<T>(r: Result<T, KcoreError>) -> KcoreError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

fn new_account() -> NewAccount {
    Client::create_account(&ACC, &DEV).unwrap()
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let pk = VerifyingKey::from_bytes(pk.try_into().unwrap()).unwrap();
    pk.verify_strict(msg, &Signature::from_slice(sig).unwrap()).is_ok()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn wordlist_is_pinned() {
    let digest: String = Sha256::digest(bip39::WORDLIST).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
    assert_eq!(bip39::WORDLIST.lines().count(), 2048);
}

/// The 256-bit vectors from trezor/python-mnemonic vectors.json.
#[test]
fn bip39_trezor_vectors_both_ways() {
    let vectors = [
        ("0000000000000000000000000000000000000000000000000000000000000000", ZERO_WORDS),
        ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"),
        ("8080808080808080808080808080808080808080808080808080808080808080", "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"),
        ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"),
        ("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c", "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"),
        ("9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863", "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside"),
        ("066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad", "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform"),
        ("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f", "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"),
    ];
    for (entropy, words) in vectors {
        let entropy: [u8; 32] = hex(entropy).try_into().unwrap();
        assert_eq!(bip39::encode(&entropy).as_str(), words);
        assert_eq!(*bip39::decode(words).unwrap(), entropy);
        // Trimmed, lowercased, any whitespace.
        let messy = format!("  {}\n", words.to_uppercase().replace(' ', " \t "));
        assert_eq!(*bip39::decode(&messy).unwrap(), entropy);
    }
}

#[test]
fn bip39_rejects_bad_codes() {
    let bad_checksum = ZERO_WORDS.replace(" art", " abandon");
    let unknown = ZERO_WORDS.replace(" art", " arty");
    let short = ZERO_WORDS.replace("abandon art", "art");
    let long = format!("{ZERO_WORDS} art");
    let huge = "abandon ".repeat(200);
    for words in [bad_checksum.as_str(), &unknown, &short, &long, "", "   ", &huge] {
        assert_eq!(err(bip39::decode(words)), KcoreError::BadCode, "{words}");
        assert_eq!(err(recovery_proof(words)), KcoreError::BadCode);
    }
}

#[test]
fn create_backup_restore_keeps_identity_new_device() {
    let n = new_account();
    assert_eq!(n.backup.len(), BACKUP_LEN);
    assert_eq!(n.backup[0], 1);
    assert_eq!(n.words.split(' ').count(), 24);
    let p = n.client.public_keys();

    let r = Client::restore_account(&n.words, &n.backup, &[], &ACC, &DEV2).unwrap();
    let q = r.public_keys();
    assert_eq!((r.account_id(), r.device_id()), (&ACC, &DEV2));
    assert_eq!(q.identity_pk, p.identity_pk);
    assert_ne!(q.device_pk, p.device_pk);
    assert_ne!(q.mls_pk, p.mls_pk);

    // The certificate binds acc, dev, device key and MLS key under the identity key.
    for (c, d) in [(&p, DEV), (&q, DEV2)] {
        let msg = cert_message(&ACC, &d, &c.device_pk, &c.mls_pk);
        assert!(verify(&c.identity_pk, &msg, &c.device_cert));
        let mut bad = c.device_cert;
        bad[10] ^= 1;
        assert!(!verify(&c.identity_pk, &msg, &bad));
        let mut msg2 = msg.clone();
        msg2[20] ^= 1;
        assert!(!verify(&c.identity_pk, &msg2, &c.device_cert));
    }
    // The old cert doesn't vouch for the new device.
    assert!(!verify(&q.identity_pk, &cert_message(&ACC, &DEV2, &q.device_pk, &q.mls_pk), &p.device_cert));

    // The backup opens to the same identity key.
    let s = account::open_backup(&bip39::decode(&n.words).unwrap(), &n.backup, &ACC).unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&s.identity_sk);
    assert_eq!(sk.verifying_key().to_bytes(), p.identity_pk);
}

#[test]
fn restore_rejects_wrong_inputs() {
    let n = new_account();
    let other = new_account();
    let restore = |w: &str, b: &[u8], acc: &[u8]| err(Client::restore_account(w, b, &[], acc, &DEV2));

    // A valid code of another account.
    assert_eq!(restore(&other.words, &n.backup, &ACC), KcoreError::DecryptFailed);
    assert_eq!(restore(ZERO_WORDS, &n.backup, &ACC), KcoreError::DecryptFailed);
    // Bad checksum and unknown word.
    let mut words: Vec<String> = n.words.split(' ').map(str::to_owned).collect();
    let last = words[23].clone();
    words[23] = if last == "zoo" { "abandon".into() } else { "zoo".into() };
    let swapped = words.join(" ");
    // ~1/256 chance the swapped last word still passes the checksum.
    if bip39::decode(&swapped).is_err() {
        assert_eq!(restore(&swapped, &n.backup, &ACC), KcoreError::BadCode);
    }
    assert_eq!(restore(&ZERO_WORDS.replace(" art", " abandon"), &n.backup, &ACC), KcoreError::BadCode);
    words[23] = "notaword".into();
    assert_eq!(restore(&words.join(" "), &n.backup, &ACC), KcoreError::BadCode);
    // Another account's acc: AAD mismatch.
    assert_eq!(restore(&n.words, &n.backup, &[0xa2; 16]), KcoreError::DecryptFailed);
    // Altered salt, nonce, ciphertext, tag.
    for i in [1, 20, 50, BACKUP_LEN - 1] {
        let mut b = n.backup.clone();
        b[i] ^= 1;
        assert_eq!(restore(&n.words, &b, &ACC), KcoreError::DecryptFailed, "byte {i}");
    }
    // Wrong version, truncated, extended, wrong id lengths.
    let mut v = n.backup.clone();
    v[0] = 2;
    assert_eq!(restore(&n.words, &v, &ACC), KcoreError::BadInput);
    assert_eq!(restore(&n.words, &n.backup[..BACKUP_LEN - 1], &ACC), KcoreError::BadInput);
    assert_eq!(restore(&n.words, &[n.backup.as_slice(), &[0]].concat(), &ACC), KcoreError::BadInput);
    assert_eq!(restore(&n.words, &[], &ACC), KcoreError::BadInput);
    assert_eq!(restore(&n.words, &n.backup, &ACC[..15]), KcoreError::BadInput);
    assert!(Client::restore_account(&n.words, &n.backup, &[], &ACC, &DEV2).is_ok());
}

#[test]
fn backup_id_auth_and_key_are_separate() {
    let n = new_account();
    let p = recovery_proof(&n.words).unwrap();
    assert_eq!((&p.backup_id, &p.backup_auth), (&n.backup_id, &n.backup_auth));
    assert_eq!((p.backup_id.len(), p.backup_auth.len()), (32, 32));
    assert_ne!(p.backup_id, p.backup_auth);

    let entropy = bip39::decode(&n.words).unwrap();
    let key = backup_key(&entropy, &n.backup[1..17]).unwrap();
    assert_ne!(key.as_slice(), p.backup_id.as_slice());
    assert_ne!(key.as_slice(), p.backup_auth.as_slice());
    assert_ne!(entropy.as_slice(), p.backup_id.as_slice());
    assert_ne!(entropy.as_slice(), p.backup_auth.as_slice());
    // Deterministic per code, different across codes.
    assert_eq!(recovery_proof(&n.words.to_uppercase()).unwrap().backup_auth, p.backup_auth);
    assert_ne!(recovery_proof(ZERO_WORDS).unwrap().backup_id, p.backup_id);
}

#[test]
fn sign_session_uses_device_key() {
    let c = new_account().client;
    let p = c.public_keys();
    let nonce = [7u8; 32];
    let sig = c.sign_session(&nonce).unwrap();
    let msg = session_message(&ACC, &DEV, &nonce);
    assert!(verify(&p.device_pk, &msg, &sig));
    assert!(!verify(&p.identity_pk, &msg, &sig));
    assert!(!verify(&p.mls_pk, &msg, &sig));
    assert!(!verify(&p.device_pk, &session_message(&ACC, &DEV, &[8u8; 32]), &sig));
    for len in [0, 31, 33, 64] {
        assert_eq!(err(c.sign_session(&vec![7u8; len])), KcoreError::BadInput);
    }
}

#[test]
fn error_display_has_no_input() {
    let n = new_account();
    let secret = "zebrasecret";
    let words = n.words.replace(n.words.split(' ').next().unwrap(), secret);
    let errors = [
        err(Client::restore_account(&words, &n.backup, &[], &ACC, &DEV2)),
        err(recovery_proof(&words)),
        err(Client::restore_account(&n.words, &n.backup, &[], &[0xa2; 16], &DEV2)),
        err(Client::restore_account(&n.words, &n.backup[..40], &[], &ACC, &DEV2)),
    ];
    for e in errors {
        let s = e.to_string();
        assert!(["bad_code", "decrypt_failed", "bad_input"].contains(&s.as_str()), "{s}");
        assert!(!s.contains(secret), "{s}");
    }
}

#[test]
fn wasm_new_account_words_move_once() {
    let mut n = kcore::Client::create_account(&ACC, &DEV).unwrap();
    let words = n.take_words();
    assert_eq!(words.split(' ').count(), 24);
    assert_eq!(n.take_words(), "");
    let p = kcore::recovery_proof(&words).unwrap();
    assert_eq!((p.backup_id, p.backup_auth), (n.backup_id.clone(), n.backup_auth.clone()));
    let c = n.take_client().unwrap();
    assert_eq!(c.public_keys().identity_pk.len(), 32);
}

/// Prints the native Argon2id time (64 MiB, t=3); run with `--nocapture`.
#[test]
fn argon2_timing() {
    let t = Instant::now();
    backup_key(&[1; 32], &[2; 16]).unwrap();
    println!("argon2id m=64MiB t=3 p=1: {} ms", t.elapsed().as_millis());
}

// The safety number.
mod safety {
    use kcore::account::safety_number;
    use kcore::core::KcoreError;
    use sha2::{Digest, Sha256};

    const A: [u8; 16] = [0x01; 16];
    const B: [u8; 16] = [0x02; 16];
    const KA: [u8; 32] = [0xaa; 32];
    const KB: [u8; 32] = [0xbb; 32];

    #[test]
    fn both_sides_see_the_same_60_digits() {
        let n = safety_number(&A, &KA, &B, &KB).unwrap();
        assert_eq!(n, safety_number(&B, &KB, &A, &KA).unwrap());
        assert_eq!(n.len(), 60);
        assert!(n.bytes().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn matches_the_spec() {
        // Recomputed here from its description, so a format change fails.
        let side = |acc: &[u8], ik: &[u8]| {
            let h = Sha256::new().chain_update(b"kara/safety/v1").chain_update(acc).chain_update(ik).finalize();
            (0..6).map(|i| format!("{:05}", h[5 * i..5 * i + 5].iter().fold(0u64, |n, b| n * 256 + *b as u64) % 100_000)).collect::<String>()
        };
        assert_eq!(safety_number(&A, &KA, &B, &KB).unwrap(), side(&A, &KA) + &side(&B, &KB));
    }

    #[test]
    fn known_answer() {
        // Computed outside kcore (Node crypto, BigInt) from the description; either argument order, sides ordered by acc bytes.
        const N: &str = "512605741257174864077520591955941901053979442141431968683015";
        assert_eq!(safety_number(&A, &KA, &B, &KB).unwrap(), N);
        assert_eq!(safety_number(&B, &KB, &A, &KA).unwrap(), N);
    }

    #[test]
    fn a_swapped_key_or_account_changes_the_number() {
        let n = safety_number(&A, &KA, &B, &KB).unwrap();
        let mut kb2 = KB;
        kb2[31] ^= 1;
        assert_ne!(n, safety_number(&A, &KA, &B, &kb2).unwrap());
        assert_ne!(n, safety_number(&A, &KB, &B, &KA).unwrap()); // keys swapped between the two accounts
        let c = [0x03; 16];
        assert_ne!(n, safety_number(&A, &KA, &c, &KB).unwrap());
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(matches!(safety_number(&A, &KA, &A, &KB), Err(KcoreError::BadInput)));
        assert!(matches!(safety_number(&A, &KA[..31], &B, &KB), Err(KcoreError::BadInput)));
        assert!(matches!(safety_number(&A, &KA, &B, &[0u8; 33]), Err(KcoreError::BadInput)));
    }
}
