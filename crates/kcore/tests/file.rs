// Chunked attachment AEAD.
use kcore::core::KcoreError;
use kcore::file::{open, padme, seal, sealed_len, CHUNK, MAX_FILE};

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn round_trips_at_chunk_edges() {
    for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
        let (key, ct) = seal(&data(n)).unwrap();
        assert_eq!(ct.len(), sealed_len(n), "length for {n}");
        let pt = open(key.as_ref(), &ct).unwrap();
        assert_eq!(pt.len(), padme(n));
        assert_eq!(&pt[..n], &data(n)[..]);
        assert!(pt[n..].iter().all(|b| *b == 0));
    }
}

#[test]
fn keys_and_ciphertexts_are_fresh() {
    let (k1, c1) = seal(b"same").unwrap();
    let (k2, c2) = seal(b"same").unwrap();
    assert_ne!(k1.as_ref(), k2.as_ref());
    assert_ne!(c1, c2);
}

#[test]
fn wrong_key_flipped_bit_cut_or_extension_fail() {
    let (key, ct) = seal(&data(2 * CHUNK + 5)).unwrap();
    let (other, _) = seal(b"x").unwrap();
    assert!(matches!(open(other.as_ref(), &ct), Err(KcoreError::DecryptFailed)));
    let mut flipped = ct.clone();
    flipped[ct.len() / 2] ^= 1;
    assert!(matches!(open(key.as_ref(), &flipped), Err(KcoreError::DecryptFailed)));
    // Cut at a chunk boundary: the new last chunk was sealed as not-last.
    let cut = &ct[..1 + 19 + 2 * (CHUNK + 16)];
    assert!(matches!(open(key.as_ref(), cut), Err(KcoreError::DecryptFailed)));
    // Two chunks swapped.
    let (a, b) = (1 + 19, 1 + 19 + CHUNK + 16);
    let mut swapped = ct.clone();
    swapped[a..b].copy_from_slice(&ct[b..b + CHUNK + 16]);
    swapped[b..b + CHUNK + 16].copy_from_slice(&ct[a..b]);
    assert!(matches!(open(key.as_ref(), &swapped), Err(KcoreError::DecryptFailed)));
    // A whole extra chunk appended.
    let mut longer = ct.clone();
    longer.extend_from_slice(&ct[a..b]);
    assert!(matches!(open(key.as_ref(), &longer), Err(KcoreError::DecryptFailed)));
}

#[test]
fn sizes_and_versions_are_checked() {
    assert!(matches!(seal(&vec![0; MAX_FILE + 1]), Err(KcoreError::BadInput)));
    let (key, mut ct) = seal(b"hi").unwrap();
    assert!(matches!(open(&key[..31], &ct), Err(KcoreError::BadInput)));
    ct[0] = 2;
    assert!(matches!(open(key.as_ref(), &ct), Err(KcoreError::BadInput)));
    assert!(matches!(open(key.as_ref(), &[1; 20]), Err(KcoreError::BadInput)));
}

#[test]
fn padme_rounds_up_by_at_most_12_percent() {
    assert_eq!([0, 1, 2, 3, 9, 100, 1000].map(padme), [0, 1, 2, 3, 10, 104, 1024]);
    assert_eq!(padme(MAX_FILE), MAX_FILE);
    for n in [5, 77, 1_000, 123_456, 1 << 20, (1 << 20) + 1, 7_654_321, MAX_FILE - 1] {
        let p = padme(n);
        assert!(p >= n && p <= MAX_FILE.max(n) && (p - n) * 100 <= n * 12, "{n} -> {p}");
    }
    // Files of nearby sizes share one padded size.
    assert_eq!(padme(1_000_001), padme(1_010_000));
}

#[test]
fn edge_cuts_and_sizes_fail() {
    // An exact multiple of the chunk size: dropping the whole last chunk leaves a non-last chunk at the end.
    let (key, ct) = seal(&data(2 * CHUNK)).unwrap();
    let cut = &ct[..ct.len() - (CHUNK + 16)];
    assert_eq!(open(key.as_ref(), cut).unwrap_err(), KcoreError::DecryptFailed);
    // The empty file's single tag is checked.
    let (key, mut ct) = seal(&[]).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 1;
    assert_eq!(open(key.as_ref(), &ct).unwrap_err(), KcoreError::DecryptFailed);
    // Longer than the largest file can seal to.
    let big = vec![1u8; sealed_len(MAX_FILE) + 1];
    assert_eq!(open(&[0u8; 32], &big).unwrap_err(), KcoreError::BadInput);
}

// P2P files sealed a chunk at a time.
mod p2p {
    use super::data;
    use kcore::core::KcoreError;
    use kcore::file::{chunks, open, open_piece, padme, sealed_len, sha256, Sealer, CHUNK, HEADER, MAX_P2P};

    fn pieces(n: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
        let d = data(n);
        let mut s = Sealer::new(n).unwrap();
        let ps: Vec<Vec<u8>> = (0..s.chunks()).map(|i| s.push(&d[(i * CHUNK).min(n)..((i + 1) * CHUNK).min(n)]).unwrap()).collect();
        assert!(matches!(s.push(&[]), Err(KcoreError::BadInput)), "no piece past the last");
        (s.key().to_vec(), ps)
    }

    #[test]
    fn joined_pieces_are_a_sealed_file_and_each_piece_opens() {
        for n in [0, 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
            let (key, ps) = pieces(n);
            assert_eq!(ps.len(), chunks(n));
            let all = ps.concat();
            assert_eq!(all.len(), sealed_len(n), "length for {n}");
            let pt = open(&key, &all).unwrap();
            assert_eq!(&pt[..n], &data(n)[..]);
            let header = &ps[0][..HEADER];
            let mut joined = Vec::new();
            for (i, p) in ps.iter().enumerate() {
                joined.extend_from_slice(&open_piece(&key, header, i, ps.len(), p).unwrap());
            }
            assert_eq!(joined.len(), padme(n));
            assert_eq!(&joined[..n], &data(n)[..]);
        }
    }

    #[test]
    fn moved_cut_or_tampered_pieces_fail() {
        let (key, ps) = pieces(3 * CHUNK);
        let h = ps[0][..HEADER].to_vec();
        let n = ps.len();
        let bad = |r: Result<_, KcoreError>| assert!(matches!(r, Err(KcoreError::DecryptFailed)));
        bad(open_piece(&key, &h, 1, n, &ps[2])); // moved
        bad(open_piece(&key, &h, 2, n + 1, &ps[2])); // the file claimed longer: the last flag no longer fits
        bad(open_piece(&key, &h, 1, 2, &ps[1])); // cut short: piece 1 isn't the last
        bad(open_piece(&key, &h, 0, n, &ps[0][HEADER..])); // piece 0 without its header
        let mut t = ps[1].clone();
        t[5] ^= 1;
        bad(open_piece(&key, &h, 1, n, &t));
        bad(open_piece(&[7u8; 32], &h, 1, n, &ps[1]));
        assert!(matches!(open_piece(&key, &h, n, n, &ps[1]), Err(KcoreError::BadInput)));
    }

    #[test]
    fn limits_and_fresh_keys() {
        assert!(matches!(Sealer::new(MAX_P2P + 1), Err(KcoreError::BadInput)));
        assert_eq!(padme(MAX_P2P), MAX_P2P);
        let mut s = Sealer::new(10).unwrap();
        assert!(matches!(s.push(&[0; 11]), Err(KcoreError::BadInput)), "more than the chunk holds");
        assert!(matches!(s.push(&[0; 9]), Err(KcoreError::BadInput)), "less than the chunk holds");
        let mut m = Sealer::new(CHUNK + 1).unwrap();
        assert!(matches!(m.push(&vec![0; CHUNK - 1]), Err(KcoreError::BadInput)), "a short middle chunk");
        assert!(m.push(&vec![0; CHUNK]).is_ok() && m.push(&[1]).is_ok());
        assert_ne!(Sealer::new(10).unwrap().key(), s.key());
    }

    #[test]
    fn sha256_matches_the_standard_vector() {
        let h: Vec<String> = sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(h.concat(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
