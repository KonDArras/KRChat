use kcore::account::Id;
use kcore::core::{Client, Incoming, KcoreError, DEVICE_LEN, KEY_PACKAGE_LIFETIME};
use openmls::prelude::tls_codec::DeserializeBytes;
use openmls::prelude::{KeyPackageIn, OpenMlsProvider, ProtocolVersion};
use openmls_rust_crypto::OpenMlsRustCrypto;

fn err<T>(r: Result<T, KcoreError>) -> KcoreError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

/// Test account n: acc = [n; 16], dev = [n + 100; 16].
fn ids(n: u8) -> (Id, Id) {
    ([n; 16], [n + 100; 16])
}

fn mk(n: u8) -> Client {
    let (acc, dev) = ids(n);
    Client::create_account(&acc, &dev).unwrap().client
}

/// The server's device record for a client: acc ‖ dev ‖ identity_pk ‖ device_pk ‖ mls_pk ‖ cert.
fn rec(c: &Client) -> Vec<u8> {
    let p = c.public_keys();
    let r = [&c.account_id()[..], c.device_id(), &p.identity_pk, &p.device_pk, &p.mls_pk, &p.device_cert].concat();
    assert_eq!(r.len(), DEVICE_LEN);
    r
}

fn recs(cs: &[&Client]) -> Vec<u8> {
    cs.iter().flat_map(|c| rec(c)).collect()
}

fn import(key: &[u8], blob: &[u8], n: u8) -> Result<Client, KcoreError> {
    let (acc, dev) = ids(n);
    Client::import_state(key, blob, &acc, &dev)
}

fn app(m: Incoming) -> (Id, Id, Vec<u8>) {
    (m.sender_acc, m.sender_dev, m.plaintext.to_vec())
}

fn from(n: u8, p: &[u8]) -> (Id, Id, Vec<u8>) {
    let (acc, dev) = ids(n);
    (acc, dev, p.to_vec())
}

const GID: [u8; 16] = [0x42; 16];

/// A opens a 1:1 chat with B: the server picked GID, both sides check the other's certified device.
fn pair() -> (Client, Client) {
    let mut a = mk(1);
    let mut b = mk(2);
    a.create_group(&GID).unwrap();
    let kp = b.key_package(false).unwrap();
    let add = a.add_members(&GID, &[kp], &rec(&b)).unwrap();
    b.process_welcome(&add.welcome, &GID, &rec(&a)).unwrap();
    (a, b)
}

#[test]
fn one_to_one_exchange_and_members() {
    let (mut a, mut b) = pair();
    let m = b.process_message(&a.encrypt(&GID, b"hi from a").unwrap(), &GID).unwrap();
    assert_eq!((m.group_id.as_slice(), m.epoch), (&GID[..], 1));
    assert_eq!(app(m), from(1, b"hi from a"));
    assert_eq!(app(a.process_message(&b.encrypt(&GID, b"hi from b").unwrap(), &GID).unwrap()), from(2, b"hi from b"));

    let sorted = |x: &Client| {
        let mut m = x.members(&GID).unwrap();
        m.sort_by_key(|m| m.leaf);
        m.iter().map(|m| (m.acc, m.dev, m.leaf, m.fingerprint)).collect::<Vec<_>>()
    };
    let (ma, mb) = (sorted(&a), sorted(&b));
    assert_eq!(ma.iter().map(|m| (m.0, m.1, m.2)).collect::<Vec<_>>(), [(ids(1).0, ids(1).1, 0), (ids(2).0, ids(2).1, 1)]);
    // The fingerprint is of each device's MLS key, so both sides see the same ones.
    assert_eq!(ma, mb);
    assert_ne!(ma[0].3, ma[1].3);
}

/// The step-6 shape: one commit can add several devices, each gets the same Welcome.
#[test]
fn one_commit_adds_two_devices() {
    let mut a = mk(1);
    let mut b = mk(2);
    let mut c = mk(3);
    a.create_group(&GID).unwrap();
    let kps = [b.key_package(false).unwrap(), c.key_package(false).unwrap()];
    let add = a.add_members(&GID, &kps, &recs(&[&b, &c])).unwrap();
    b.process_welcome(&add.welcome, &GID, &recs(&[&a, &c])).unwrap();
    c.process_welcome(&add.welcome, &GID, &recs(&[&a, &b])).unwrap();
    let msg = a.encrypt(&GID, b"to both").unwrap();
    assert_eq!(app(b.process_message(&msg, &GID).unwrap()), from(1, b"to both"));
    assert_eq!(app(c.process_message(&msg, &GID).unwrap()), from(1, b"to both"));
}

#[test]
fn create_group_takes_the_server_id_once() {
    let mut a = mk(1);
    assert_eq!(err(a.create_group(&[1; 15])), KcoreError::BadInput);
    assert_eq!(err(a.create_group(&[1; 17])), KcoreError::BadInput);
    a.create_group(&GID).unwrap();
    assert_eq!(err(a.create_group(&GID)), KcoreError::BadInput);
}

// I27: a KeyPackage is only added if its credential and MLS key belong to a device the account's identity certified.
#[test]
fn add_refuses_uncertified_devices() {
    let mut a = mk(1);
    let mut b = mk(2);
    let mut eve = mk(5);
    a.create_group(&GID).unwrap();
    let kp_b = b.key_package(false).unwrap();

    // Records the server could forge or swap.
    let good = rec(&b);
    let mut bad_cert = good.clone();
    bad_cert[DEVICE_LEN - 1] ^= 1;
    let mut eve_mls = good.clone(); // B's ids and identity, Eve's MLS key: the cert no longer verifies.
    eve_mls[64 + 32..64 + 64].copy_from_slice(&eve.public_keys().mls_pk);
    let mut other_identity = good.clone(); // B's cert presented under Eve's identity key.
    other_identity[32..64].copy_from_slice(&eve.public_keys().identity_pk);
    for (name, devices) in [("cert", bad_cert), ("mls", eve_mls), ("identity", other_identity)] {
        assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp_b), &devices)), KcoreError::Policy, "{name}");
    }

    // A valid record for another device does not vouch for B's package, nor Eve's package for B's record.
    assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp_b), &rec(&eve))), KcoreError::Policy);
    assert_eq!(err(a.add_members(&GID, &[eve.key_package(false).unwrap()], &rec(&b))), KcoreError::Policy);
    // Eve's own record relabelled with B's account and device ids.
    let p = eve.public_keys();
    let forged = [&ids(2).0[..], &ids(2).1, &p.identity_pk, &p.device_pk, &p.mls_pk, &p.device_cert].concat();
    assert_eq!(err(a.add_members(&GID, &[eve.key_package(false).unwrap()], &forged)), KcoreError::Policy);

    // Own device, the same device twice, malformed lists.
    let own = a.key_package(false).unwrap();
    assert_eq!(err(a.add_members(&GID, &[own], &rec(&a))), KcoreError::Policy);
    let kp_b2 = b.key_package(false).unwrap();
    assert_eq!(err(a.add_members(&GID, &[kp_b.clone(), kp_b2], &recs(&[&b, &eve]))), KcoreError::Policy);
    assert_eq!(err(a.add_members(&GID, &[], &good)), KcoreError::BadInput);
    assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp_b), &good[1..])), KcoreError::BadInput);
    assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp_b), &[])), KcoreError::BadInput);
    assert_eq!(err(a.add_members(&GID, &[b"junk".to_vec()], &good)), KcoreError::BadInput);
    assert_eq!(err(a.add_members(&[9; 16], std::slice::from_ref(&kp_b), &good)), KcoreError::UnknownGroup);

    // And the control: the real record works.
    a.add_members(&GID, &[kp_b], &good).unwrap();
}

// I28: a Welcome is joined only for the group the mailbox named, never one we have, and only with certified peers.
// A refused Welcome uses up its KeyPackage (OpenMLS deletes it when staging), so each case gets a fresh one.
#[test]
fn welcome_checks_group_and_members() {
    let mut a = mk(1);
    let mut b = mk(2);
    let eve = mk(5);
    let mut bad = rec(&a);
    bad[DEVICE_LEN - 1] ^= 1;
    let cases: [(&[u8], Vec<u8>, KcoreError); 5] = [
        (&[7; 16], rec(&a), KcoreError::Policy),
        (&GID[..15], rec(&a), KcoreError::Policy),
        // The creator must be a certified device: Eve's record, or A's with a broken cert, does not do.
        (&GID, rec(&eve), KcoreError::Policy),
        (&GID, bad, KcoreError::Policy),
        (&GID, vec![], KcoreError::BadInput),
    ];
    for (i, (expected, devices, e)) in cases.into_iter().enumerate() {
        let gid = [i as u8 + 0x60; 16];
        let expected = if expected.len() == 16 && expected[0] == 0x42 { &gid[..] } else { expected };
        a.create_group(&gid).unwrap();
        let add = a.add_members(&gid, &[b.key_package(false).unwrap()], &rec(&b)).unwrap();
        assert_eq!(err(b.process_welcome(&add.welcome, expected, &devices)), e, "case {i}");
    }

    a.create_group(&GID).unwrap();
    let add = a.add_members(&GID, &[b.key_package(false).unwrap()], &rec(&b)).unwrap();
    b.process_welcome(&add.welcome, &GID, &rec(&a)).unwrap();
    // A second Welcome for a group B already has is refused before it is opened.
    assert_eq!(err(b.process_welcome(&add.welcome, &GID, &rec(&a))), KcoreError::Policy);
}

// I34: the Welcome must hold every account the server lists for the group; a group of three that leaves C out is refused.
#[test]
fn welcome_must_hold_every_listed_account() {
    let mut a = mk(1);
    let mut b = mk(2);
    let mut c = mk(3);
    a.create_group(&GID).unwrap();
    let add = a.add_members(&GID, &[b.key_package(false).unwrap()], &rec(&b)).unwrap();
    assert_eq!(err(b.process_welcome(&add.welcome, &GID, &recs(&[&a, &c]))), KcoreError::Policy);

    let g2 = [0x43; 16];
    a.create_group(&g2).unwrap();
    let add = a.add_members(&g2, &[b.key_package(false).unwrap(), c.key_package(false).unwrap()], &recs(&[&b, &c])).unwrap();
    // Two records for one device (a reused device id) are refused.
    assert_eq!(err(b.process_welcome(&add.welcome, &g2, &recs(&[&a, &c, &c]))), KcoreError::Policy);
    // The joiner's own record may be in the list too (the server lists every member).
    b.process_welcome(&add.welcome, &g2, &recs(&[&a, &b, &c])).unwrap();
    c.process_welcome(&add.welcome, &g2, &recs(&[&a, &b])).unwrap();
    let ct = c.encrypt(&g2, b"three").unwrap();
    assert_eq!(app(b.process_message(&ct, &g2).unwrap()), from(3, b"three"));
}

// I28: membership of a 1:1 chat is fixed, so every commit is refused.
#[test]
fn commits_are_refused() {
    let (mut a, mut b) = pair();
    let old = b.encrypt(&GID, b"epoch 1").unwrap();
    let mut c = mk(3);
    let add_c = a.add_members(&GID, &[c.key_package(false).unwrap()], &rec(&c)).unwrap();
    assert_eq!(err(b.process_message(&add_c.commit, &GID)), KcoreError::Policy);
    // B stays where it was: A's next message is from an epoch B never reached.
    assert_eq!(err(b.process_message(&a.encrypt(&GID, b"x").unwrap(), &GID)), KcoreError::WrongEpoch);
    // A moved to epoch 2 and keeps no past-epoch secrets.
    assert_eq!(err(a.process_message(&old, &GID)), KcoreError::WrongEpoch);
}

#[test]
fn ciphertext_hides_plaintext() {
    let (mut a, _) = pair();
    let ct = a.encrypt(&GID, b"secret-marker-123").unwrap();
    assert!(!ct.windows(17).any(|w| w == b"secret-marker-123"));
}

#[test]
fn padding_buckets_ciphertext_length() {
    let (mut a, mut b) = pair();
    // The padded frame also holds the signature and framing, so ~180 B fits the first bucket.
    assert_eq!(a.encrypt(&GID, b"hi").unwrap().len(), a.encrypt(&GID, &[7u8; 150]).unwrap().len());
    // Bucketing survives the joiner's config too (Welcome path).
    assert_eq!(b.encrypt(&GID, b"x").unwrap().len(), b.encrypt(&GID, &[7u8; 150]).unwrap().len());
}

#[test]
fn key_package_lifetime_and_last_resort() {
    let mut a = mk(1);
    let provider = OpenMlsRustCrypto::default();
    for last_resort in [false, true] {
        let raw = a.key_package(last_resort).unwrap();
        let kp = KeyPackageIn::tls_deserialize_exact_bytes(&raw)
            .unwrap()
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        let l = kp.life_time();
        // OpenMLS backdates not_before by one hour for clock skew.
        assert_eq!(l.not_after() - l.not_before(), KEY_PACKAGE_LIFETIME + 3600);
        assert_eq!(kp.last_resort(), last_resort);
    }
}

#[test]
fn drop_group_forgets_it() {
    let (mut a, mut b) = pair();
    let msg = a.encrypt(&GID, b"x").unwrap();
    b.drop_group(&GID).unwrap();
    assert_eq!(err(b.process_message(&msg, &GID)), KcoreError::UnknownGroup);
    assert_eq!(err(b.members(&GID)), KcoreError::UnknownGroup);
    assert_eq!(err(b.drop_group(&GID)), KcoreError::UnknownGroup);
    // A restarted chat can reuse the slot with a new id.
    b.create_group(&[0x43; 16]).unwrap();
}

// I30: the local history is sealed under a key derived from the archive key, bound to the account and the chat.
#[test]
fn cache_is_bound_to_account_and_chat() {
    let a = mk(1);
    let blob = a.seal_cache(&GID, b"history").unwrap();
    assert_eq!(blob[0], 1);
    assert!(!blob.windows(7).any(|w| w == b"history"));
    assert_ne!(blob, a.seal_cache(&GID, b"history").unwrap());
    assert_eq!(a.open_cache(&GID, &blob).unwrap().as_slice(), b"history");

    assert_eq!(err(a.open_cache(&[7; 16], &blob)), KcoreError::DecryptFailed);
    assert_eq!(err(mk(2).open_cache(&GID, &blob)), KcoreError::DecryptFailed);
    // Same account id, other archive key (another account that claims the id).
    assert_eq!(err(mk(1).open_cache(&GID, &blob)), KcoreError::DecryptFailed);
    for i in [1, 30, blob.len() - 1] {
        let mut t = blob.clone();
        t[i] ^= 1;
        assert_eq!(err(a.open_cache(&GID, &t)), KcoreError::DecryptFailed, "byte {i}");
    }
    let mut v = blob.clone();
    v[0] = 2;
    assert_eq!(err(a.open_cache(&GID, &v)), KcoreError::BadInput);
    assert_eq!(err(a.open_cache(&GID, &blob[..40])), KcoreError::BadInput);
    assert_eq!(err(a.seal_cache(&GID[..15], b"x")), KcoreError::BadInput);

    // The archive key survives export/import, so the cache stays readable on the same device.
    let e = a.export_state().unwrap();
    assert_eq!(import(&e.key, &e.blob, 1).unwrap().open_cache(&GID, &blob).unwrap().as_slice(), b"history");
}

#[test]
fn wasm_state_export_take_key_moves_once() {
    let (acc, dev) = ids(2);
    let mut n = kcore::Client::create_account(&acc, &dev).unwrap();
    let b = n.take_client().unwrap();
    let mut e = b.export_state().unwrap();
    let k = e.take_key();
    assert_eq!(k.len(), 32);
    assert!(e.take_key().is_empty());
    let restored = kcore::Client::import_state(k, &e.blob, &acc, &dev).unwrap();
    assert_eq!((restored.account_id(), restored.device_id()), (acc.to_vec(), dev.to_vec()));
    assert_eq!(restored.public_keys().device_pk, b.public_keys().device_pk);
}

#[test]
fn export_import_roundtrip() {
    let (mut a, b) = pair();
    let e = b.export_state().unwrap();
    assert_eq!(e.key.len(), 32);
    assert_eq!(e.blob[0], 4);
    // Fresh K and nonce per export.
    let e2 = b.export_state().unwrap();
    assert_ne!(*e.key, *e2.key);
    assert_ne!(e.blob[1..25], e2.blob[1..25]);

    let mut b2 = import(&e.key, &e.blob, 2).unwrap();
    assert_eq!((b2.account_id(), b2.device_id()), (&ids(2).0, &ids(2).1));
    let (p, p2) = (b.public_keys(), b2.public_keys());
    assert_eq!((p.identity_pk, p.device_pk, p.mls_pk, p.device_cert), (p2.identity_pk, p2.device_pk, p2.mls_pk, p2.device_cert));
    let msg = a.encrypt(&GID, b"after restore").unwrap();
    assert_eq!(app(b2.process_message(&msg, &GID).unwrap()), from(1, b"after restore"));
    let reply = b2.encrypt(&GID, b"back").unwrap();
    assert_eq!(app(a.process_message(&reply, &GID).unwrap()), from(2, b"back"));
}

#[test]
fn import_rejects_tampering_and_wrong_key() {
    let (_, b) = pair();
    let e = b.export_state().unwrap();

    let mut bad_key = e.key.to_vec();
    bad_key[0] ^= 1;
    assert_eq!(err(import(&bad_key, &e.blob, 2)), KcoreError::StateCorrupt);
    assert_eq!(err(import(&e.key[..31], &e.blob, 2)), KcoreError::StateCorrupt);

    for i in [1, 30, e.blob.len() - 1] {
        let mut blob = e.blob.clone();
        blob[i] ^= 1;
        assert_eq!(err(import(&e.key, &blob, 2)), KcoreError::StateCorrupt, "byte {i}");
    }
    for v in [1u8, 2, 3, 5] {
        let mut old = e.blob.clone();
        old[0] = v;
        assert_eq!(err(import(&e.key, &old, 2)), KcoreError::StateCorrupt);
    }
    assert_eq!(err(import(&e.key, &e.blob[..e.blob.len() - 1], 2)), KcoreError::StateCorrupt);
    assert_eq!(err(import(&e.key, &e.blob[..10], 2)), KcoreError::StateCorrupt);
    assert_eq!(err(import(&e.key, &[], 2)), KcoreError::StateCorrupt);
}

#[test]
fn garbage_input_is_rejected() {
    let (a, mut b) = pair();
    for junk in [&[][..], &[0u8; 1][..], &[0xff; 64][..], b"not an mls message"] {
        let e = err(b.process_message(junk, &GID));
        assert!(matches!(e, KcoreError::BadInput | KcoreError::DecryptFailed), "{e}");
        assert_eq!(err(b.process_welcome(junk, &[9; 16], &rec(&a))), KcoreError::BadInput);
    }
    // A valid message that is a KeyPackage, not a Welcome.
    let mut d = mk(4);
    let kp = d.key_package(false).unwrap();
    assert_eq!(err(b.process_welcome(&kp, &[9; 16], &rec(&a))), KcoreError::BadInput);
}

#[test]
fn tampered_and_replayed_messages_fail() {
    let (mut a, mut b) = pair();
    let msg = a.encrypt(&GID, b"x").unwrap();
    let mut t = msg.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    assert_eq!(err(b.process_message(&t, &GID)), KcoreError::DecryptFailed);
    app(b.process_message(&msg, &GID).unwrap());
    // Replay: the ratchet secret is consumed.
    assert_eq!(err(b.process_message(&msg, &GID)), KcoreError::DecryptFailed);
}

#[test]
fn non_member_and_unknown_group() {
    let (mut a, _) = pair();
    let mut eve = mk(5);
    let msg = a.encrypt(&GID, b"not for eve").unwrap();
    assert_eq!(err(eve.process_message(&msg, &GID)), KcoreError::UnknownGroup);
    eve.create_group(&[0x55; 16]).unwrap();
    let from_eve = eve.encrypt(&[0x55; 16], b"hi").unwrap();
    assert_eq!(err(a.process_message(&from_eve, &[0x55; 16])), KcoreError::UnknownGroup);
    assert_eq!(err(a.encrypt(b"nope", b"x")), KcoreError::UnknownGroup);
    assert!(a.members(b"nope").is_err());
    // A Welcome meant for someone else.
    let mut d = mk(4);
    a.create_group(&[0x44; 16]).unwrap();
    let w = a.add_members(&[0x44; 16], &[d.key_package(false).unwrap()], &rec(&d)).unwrap();
    assert_eq!(err(eve.process_welcome(&w.welcome, &[0x44; 16], &rec(&a))), KcoreError::DecryptFailed);
    d.process_welcome(&w.welcome, &[0x44; 16], &rec(&a)).unwrap();
}

#[test]
fn error_display_is_code_only() {
    let codes = [
        (KcoreError::BadInput, "bad_input"),
        (KcoreError::BadCode, "bad_code"),
        (KcoreError::UnknownGroup, "unknown_group"),
        (KcoreError::WrongEpoch, "wrong_epoch"),
        (KcoreError::DecryptFailed, "decrypt_failed"),
        (KcoreError::Policy, "policy"),
        (KcoreError::StateCorrupt, "state_corrupt"),
        (KcoreError::Internal, "internal"),
    ];
    for (e, s) in codes {
        assert_eq!(e.to_string(), s);
    }
    assert_eq!(err(Client::create_account(&[1; 15], &[2; 16])), KcoreError::BadInput);
    assert_eq!(err(Client::create_account(&[1; 16], &[2; 17])), KcoreError::BadInput);
}

#[test]
fn import_with_swapped_acc_or_dev_is_state_corrupt() {
    let b = mk(2);
    let e = b.export_state().unwrap();
    let (acc, dev) = ids(2);
    let (other_acc, other_dev) = ids(3);
    assert_eq!(err(Client::import_state(&e.key, &e.blob, &other_acc, &dev)), KcoreError::StateCorrupt);
    assert_eq!(err(Client::import_state(&e.key, &e.blob, &acc, &other_dev)), KcoreError::StateCorrupt);
    assert_eq!(err(Client::import_state(&e.key, &e.blob, &dev, &acc)), KcoreError::StateCorrupt);
    assert_eq!(err(Client::import_state(&e.key, &e.blob, &acc[..15], &dev)), KcoreError::BadInput);
    assert!(Client::import_state(&e.key, &e.blob, &acc, &dev).is_ok());
}

/// Exporting and importing never creates KeyPackages or anything else, so the state doesn't grow.
#[test]
fn export_import_cycles_do_not_grow_state() {
    let (_, b) = pair();
    let first = b.export_state().unwrap();
    let mut e = b.export_state().unwrap();
    for _ in 0..20 {
        let c = import(&e.key, &e.blob, 2).unwrap();
        e = c.export_state().unwrap();
        assert_eq!(e.blob.len(), first.blob.len());
    }
    let mut c = import(&e.key, &e.blob, 2).unwrap();
    c.key_package(false).unwrap();
    assert!(c.export_state().unwrap().blob.len() > first.blob.len());
}

/// The last-resort package is not deleted when a Welcome uses it, so a second chat can still start.
#[test]
fn last_resort_package_survives_a_join() {
    let mut a = mk(1);
    let mut b = mk(2);
    let lr = b.key_package(true).unwrap();
    for g in [[0x70; 16], [0x71; 16]] {
        a.create_group(&g).unwrap();
        let add = a.add_members(&g, std::slice::from_ref(&lr), &rec(&b)).unwrap();
        b.process_welcome(&add.welcome, &g, &rec(&a)).unwrap();
    }
    // A one-time package is gone after its Welcome.
    let once = b.key_package(false).unwrap();
    let w: Vec<_> = [[0x72; 16], [0x73; 16]]
        .map(|g| {
            a.create_group(&g).unwrap();
            (g, a.add_members(&g, std::slice::from_ref(&once), &rec(&b)).unwrap().welcome)
        })
        .into();
    b.process_welcome(&w[0].1, &w[0].0, &rec(&a)).unwrap();
    assert_eq!(err(b.process_welcome(&w[1].1, &w[1].0, &rec(&a))), KcoreError::DecryptFailed);
}

/// A message filed under another chat's group id is refused before it touches a ratchet, so the real chat still reads it.
#[test]
fn misfiled_message_is_refused_without_spending_it() {
    let (mut a, mut b) = pair();
    let msg = a.encrypt(&GID, b"for GID").unwrap();
    assert_eq!(err(b.process_message(&msg, &[0x43; 16])), KcoreError::Policy);
    assert_eq!(app(b.process_message(&msg, &GID).unwrap()), from(1, b"for GID"));
}

/// I27 defence in depth: one identity key per account in a device list, and a chat must include another account.
#[test]
fn mixed_identity_keys_and_self_only_chats_are_refused() {
    use ed25519_dalek::{Signer, SigningKey};
    let mut a = mk(1);
    let mut b = mk(2);
    a.create_group(&GID).unwrap();
    let kp = b.key_package(false).unwrap();
    // A second "B" device whose certificate verifies, but under another identity key than B's real one.
    let other = SigningKey::from_bytes(&[42; 32]);
    let (dpk, mpk, dev9) = ([3u8; 32], [4u8; 32], [9u8; 16]);
    let cert = other.sign(&kcore::account::cert_message(&ids(2).0, &dev9, &dpk, &mpk)).to_bytes();
    let fake = [&ids(2).0[..], &dev9, &other.verifying_key().to_bytes(), &dpk, &mpk, &cert].concat();
    assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp), &fake[..])).to_string(), "policy"); // alone: not B's package
    let mut list = rec(&b);
    list.extend_from_slice(&fake);
    assert_eq!(err(a.add_members(&GID, std::slice::from_ref(&kp), &list)), KcoreError::Policy);

    // Only this account's other device: refused.
    let mut a2 = Client::create_account(&ids(1).0, &[77; 16]).unwrap().client;
    let kp2 = a2.key_package(false).unwrap();
    assert_eq!(err(a.add_members(&GID, &[kp2], &rec(&a2))), KcoreError::Policy);
    a.add_members(&GID, &[kp], &rec(&b)).unwrap();
}
