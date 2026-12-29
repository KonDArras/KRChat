// (I38): history bundles and their epoch keys.
use kcore::core::{Client, KcoreError};
use kcore::link;

const ACC: [u8; 16] = [1; 16];
const DEV: [u8; 16] = [101; 16];
const NEW: [u8; 16] = [102; 16];
const DEV3: [u8; 16] = [103; 16];
const CHAT: [u8; 16] = [7; 16];
const DAY: u32 = 20_261_214;

fn err<T>(r: Result<T, KcoreError>) -> KcoreError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

fn reload(c: &Client, dev: &[u8; 16]) -> Client {
    let e = c.export_state().unwrap();
    Client::import_state(&e.key, &e.blob, &ACC, dev).unwrap()
}

fn linked(old: &Client) -> Client {
    let (pending, offer) = link::start().unwrap();
    let r = old.link_approve(&offer.words, &NEW, &offer.epk, &offer.device_pk, &offer.mls_pk, &offer.msg_a).unwrap();
    pending.finish(&ACC, &NEW, &r.identity_pk, &r.msg_b, &r.sealed).unwrap()
}

#[test]
fn a_bundle_opens_only_for_its_account_chat_and_day() {
    let c = Client::create_account(&ACC, &DEV).unwrap().client;
    let b = c.seal_bundle(&CHAT, DAY, b"day of messages").unwrap();
    assert_eq!(&*c.open_bundle(&CHAT, DAY, &b).unwrap(), b"day of messages");
    assert_eq!(err(c.open_bundle(&[8; 16], DAY, &b)), KcoreError::DecryptFailed);
    assert_eq!(err(c.open_bundle(&CHAT, DAY + 1, &b)), KcoreError::DecryptFailed);
    let other = Client::create_account(&[2; 16], &DEV).unwrap().client;
    assert_eq!(err(other.open_bundle(&CHAT, DAY, &b)), KcoreError::DecryptFailed);
    let mut bad = b.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(err(c.open_bundle(&CHAT, DAY, &bad)), KcoreError::DecryptFailed);
    // An epoch this device never had.
    let mut e9 = b.clone();
    e9[1..5].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(err(c.open_bundle(&CHAT, DAY, &e9)), KcoreError::DecryptFailed);
    assert_eq!(err(c.seal_bundle(&[7; 15], DAY, b"x")), KcoreError::BadInput);
    // Padded to 1 KiB steps: 1 and 1,000 bytes look the same; 1,021 bytes need a second step.
    let len = |n: usize| c.seal_bundle(&CHAT, DAY, &vec![b'a'; n]).unwrap().len();
    assert_eq!(len(1), len(1000));
    assert_eq!(len(1021), len(1) + 1024);
    assert_eq!(&*c.open_bundle(&CHAT, DAY, &c.seal_bundle(&CHAT, DAY, b"").unwrap()).unwrap(), b"");
    assert_eq!(err(c.seal_bundle(&CHAT, 1, b"x")), KcoreError::BadInput);
}

#[test]
fn a_removed_device_cannot_read_bundles_after_a_rotation() {
    let mut first = Client::create_account(&ACC, &DEV).unwrap().client;
    let second = linked(&first);
    let old = first.seal_bundle(&CHAT, DAY, b"before").unwrap();
    assert_eq!(&*second.open_bundle(&CHAT, DAY, &old).unwrap(), b"before");
    // The second device is removed; the first, now alone, rotates.
    assert_eq!(first.arc_epoch(), 0);
    let ark = first.arc_rotate().unwrap();
    assert_eq!(&ark[..4], &1u32.to_be_bytes());
    assert_eq!(first.arc_epoch(), 1);
    let new = first.seal_bundle(&CHAT, DAY, b"after").unwrap();
    assert_eq!(&new[1..5], &1u32.to_be_bytes());
    assert_eq!(err(second.open_bundle(&CHAT, DAY, &new)), KcoreError::DecryptFailed);
    // The first device still reads both epochs, also after a reload.
    let first = reload(&first, &DEV);
    assert_eq!(&*first.open_bundle(&CHAT, DAY, &old).unwrap(), b"before");
    assert_eq!(&*first.open_bundle(&CHAT, DAY, &new).unwrap(), b"after");
    // A device linked after the rotation gets the whole ring.
    let third = linked(&first);
    assert_eq!(&*third.open_bundle(&CHAT, DAY, &old).unwrap(), b"before");
    assert_eq!(&*third.open_bundle(&CHAT, DAY, &new).unwrap(), b"after");
    assert_eq!(third.arc_epoch(), 1);
}

#[test]
fn recovery_opens_every_sealed_epoch_with_the_words() {
    let n = Client::create_account(&ACC, &DEV).unwrap();
    let words = n.words.to_string();
    let mut c = n.client;
    let e0 = c.seal_bundle(&CHAT, DAY, b"epoch 0").unwrap();
    let a1 = c.arc_rotate().unwrap();
    let e1 = c.seal_bundle(&CHAT, DAY, b"epoch 1").unwrap();
    let a2 = c.arc_rotate().unwrap();
    let e2 = c.seal_bundle(&CHAT, DAY, b"epoch 2").unwrap();
    // Garbage and a record for another epoch number are skipped, not fatal.
    let mut moved = a2.clone();
    moved[..4].copy_from_slice(&5u32.to_be_bytes());
    // A record claiming an epoch past the server's cap is skipped, so the next rotation stays valid.
    let mut huge = a2.clone();
    huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    let arks = vec![a1.clone(), vec![0, 0, 0, 3, 1, 2, 3], moved, huge, a2.clone()];
    let r = Client::restore_account(&words, &n.backup, &arks, &ACC, &DEV3).unwrap();
    assert_eq!(r.arc_epoch(), 2);
    for (b, t) in [(&e0, &b"epoch 0"[..]), (&e1, b"epoch 1"), (&e2, b"epoch 2")] {
        assert_eq!(&*r.open_bundle(&CHAT, DAY, b).unwrap(), t);
    }
    // An epoch listed twice is dropped whole: the server doesn't get to choose which record wins.
    let twice = vec![a1.clone(), [&1u32.to_be_bytes()[..], &a2[4..]].concat(), a2.clone()];
    let d = Client::restore_account(&words, &n.backup, &twice, &ACC, &DEV3).unwrap();
    assert!(d.open_bundle(&CHAT, DAY, &e1).is_err());
    assert_eq!(&*d.open_bundle(&CHAT, DAY, &e2).unwrap(), b"epoch 2");
    // Another account's words open nothing of these.
    let o = Client::create_account(&[2; 16], &DEV).unwrap();
    let r2 = Client::restore_account(&o.words, &o.backup, &[a1, a2], &[2; 16], &DEV3).unwrap();
    assert_eq!(r2.arc_epoch(), 0);
    // A recovered device can rotate again (its recovery key came from the words).
    let mut r = r;
    assert!(!r.arc_rotate().unwrap().is_empty());
    assert_eq!(r.arc_epoch(), 3);
}
