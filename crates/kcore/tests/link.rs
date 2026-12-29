// I37, I37a: linking a second device by 4 words (SPAKE2).
use kcore::core::{Client, KcoreError};
use kcore::link;

const ACC: [u8; 16] = [1; 16];
const DEV: [u8; 16] = [101; 16];
const NEW: [u8; 16] = [102; 16];

fn err<T>(r: Result<T, KcoreError>) -> KcoreError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

fn approve(old: &Client, o: &link::LinkOffer) -> Result<link::LinkReply, KcoreError> {
    old.link_approve(&o.words, &NEW, &o.epk, &o.device_pk, &o.mls_pk, &o.msg_a)
}

#[test]
fn link_round_trip_gives_a_certified_device_without_the_identity_key() {
    let old = Client::create_account(&ACC, &DEV).unwrap().client;
    let (pending, offer) = link::start().unwrap();
    let words: Vec<&str> = offer.words.split(' ').collect();
    assert_eq!(words.len(), 4);
    // Case and spacing don't matter; word 1 is the nameplate.
    let messy = format!("  {}   {} {}\t{} ", words[0].to_uppercase(), words[1], words[2], words[3]);
    assert_eq!(link::lookup_of(&messy).unwrap(), offer.nameplate);
    assert_eq!(offer.msg_a.len(), link::MSG_LEN);
    let r = old.link_approve(&messy, &NEW, &offer.epk, &offer.device_pk, &offer.mls_pk, &offer.msg_a).unwrap();
    let new = pending.finish(&ACC, &NEW, &r.identity_pk, &r.msg_b, &r.sealed).unwrap();
    let (po, pn) = (old.public_keys(), new.public_keys());
    assert_eq!(po.identity_pk, pn.identity_pk);
    assert_eq!(pn.device_pk, offer.device_pk);
    assert!(old.can_link() && !new.can_link());
    // The linked device can't approve a third one.
    let (_, o2) = link::start().unwrap();
    assert_eq!(err(new.link_approve(&o2.words, &[103; 16], &o2.epk, &o2.device_pk, &o2.mls_pk, &o2.msg_a)), KcoreError::Policy);
    // Same archive key: a cache record sealed by one opens on the other.
    let rec = old.seal_cache(&[9; 16], b"shared history").unwrap();
    assert_eq!(&*new.open_cache(&[9; 16], &rec).unwrap(), b"shared history");
    // The state survives export and import with no identity key.
    let e = new.export_state().unwrap();
    let back = Client::import_state(&e.key, &e.blob, &ACC, &NEW).unwrap();
    assert!(!back.can_link());
    assert_eq!(back.public_keys().device_cert, pn.device_cert);
}

// I37a: only 4 list words pass, before anything is fetched.
#[test]
fn only_four_list_words_parse() {
    let (_, offer) = link::start().unwrap();
    let w: Vec<&str> = offer.words.split(' ').collect();
    for bad in [
        "not a code".to_string(),
        format!("{} {} {}", w[0], w[1], w[2]),
        format!("{} {} {} {} {}", w[0], w[1], w[2], w[3], w[0]),
        format!("{} {} {} zzzzzz", w[0], w[1], w[2]),
        format!("kara:{}", offer.words.as_str()),
        "abandon ".repeat(40),
    ] {
        assert_eq!(err(link::lookup_of(&bad)), KcoreError::BadCode, "{bad}");
    }
}

// I37: a key swapped by the server, a msgA of its own or a wrong word: the box doesn't open, and no certificate was
// ever sent in clear.
#[test]
fn a_swapped_offer_or_wrong_words_give_a_reply_that_does_not_open() {
    let old = Client::create_account(&ACC, &DEV).unwrap().client;
    let (_, evil) = link::start().unwrap();
    for case in 0..5 {
        let (pending, offer) = link::start().unwrap();
        let mut o = link::LinkOffer { words: offer.words.clone(), poll: offer.poll, epk: offer.epk.clone(), device_pk: offer.device_pk, mls_pk: offer.mls_pk.clone(), msg_a: offer.msg_a.clone(), nameplate: offer.nameplate };
        match case {
            0 => o.epk = evil.epk.clone(),
            1 => o.device_pk = evil.device_pk,
            2 => o.mls_pk = evil.mls_pk.clone(),
            3 => o.msg_a = evil.msg_a.clone(),
            _ => {
                // the right nameplate, one other word
                let mut w: Vec<String> = offer.words.split(' ').map(String::from).collect();
                let e: Vec<&str> = evil.words.split(' ').collect();
                w[3] = if e[3] == w[3] { e[2].to_string() } else { e[3].to_string() };
                o.words = zeroize::Zeroizing::new(w.join(" "));
            }
        }
        let r = approve(&old, &o).unwrap();
        assert_eq!(err(pending.finish(&ACC, &NEW, &r.identity_pk, &r.msg_b, &r.sealed)), KcoreError::Policy, "case {case}");
    }
    // A malformed msgA is refused on the old device.
    let (_, offer) = link::start().unwrap();
    assert_eq!(err(old.link_approve(&offer.words, &NEW, &offer.epk, &offer.device_pk, &offer.mls_pk, &[0; 33])), KcoreError::BadInput);
    // Another account's reply, made for another offer, doesn't open either.
    let (pending, _) = link::start().unwrap();
    let other = Client::create_account(&[2; 16], &[103; 16]).unwrap().client;
    let (_, o3) = link::start().unwrap();
    let forged = approve(&other, &o3).unwrap();
    assert_eq!(err(pending.finish(&ACC, &NEW, &forged.identity_pk, &forged.msg_b, &forged.sealed)), KcoreError::Policy);
}

// The box's AAD binds account, device and identity key (all relayed by the server).
#[test]
fn the_reply_is_bound_to_account_device_and_identity_key() {
    let old = Client::create_account(&ACC, &DEV).unwrap().client;
    for case in 0..3 {
        let (pending, offer) = link::start().unwrap();
        let r = approve(&old, &offer).unwrap();
        let (mut acc, mut dev, mut ipk) = (ACC, NEW, r.identity_pk);
        match case {
            0 => acc = [3; 16],
            1 => dev = [104; 16],
            _ => ipk[0] ^= 1,
        }
        assert_eq!(err(pending.finish(&acc, &dev, &ipk, &r.msg_b, &r.sealed)), KcoreError::Policy, "case {case}");
    }
}

// I34 per device: a Welcome that leaves out one of a member's listed devices is refused.
#[test]
fn a_welcome_missing_a_listed_device_is_refused() {
    let rec = |c: &Client| {
        let p = c.public_keys();
        [&c.account_id()[..], c.device_id(), &p.identity_pk, &p.device_pk, &p.mls_pk, &p.device_cert].concat()
    };
    let mut old = Client::create_account(&ACC, &DEV).unwrap().client;
    let (pending, offer) = link::start().unwrap();
    let r = approve(&old, &offer).unwrap();
    let mut new = pending.finish(&ACC, &NEW, &r.identity_pk, &r.msg_b, &r.sealed).unwrap();
    let mut b = Client::create_account(&[2; 16], &[103; 16]).unwrap().client;
    let gid = [0x51; 16];
    b.create_group(&gid).unwrap();
    // b adds only the old device, but the server lists both of the account's devices.
    let add = b.add_members(&gid, &[old.key_package(false).unwrap()], &rec(&old)).unwrap();
    let both = [rec(&b), rec(&old), rec(&new)].concat();
    assert_eq!(err(old.process_welcome(&add.welcome, &gid, &both)), KcoreError::Policy);
    let g2 = [0x52; 16];
    b.create_group(&g2).unwrap();
    let kps = [old.key_package(false).unwrap(), new.key_package(false).unwrap()];
    let add = b.add_members(&g2, &kps, &[rec(&old), rec(&new)].concat()).unwrap();
    old.process_welcome(&add.welcome, &g2, &both).unwrap();
    new.process_welcome(&add.welcome, &g2, &both).unwrap();
}
