use super::*;
use crate::cipher::aes::TAG_LEN;

fn written(nonce: [u8; 12], plaintext: Vec<u8>) -> CipherText {
    CipherTextBuilder::new()
        .append_nonce(Nonce::new(nonce))
        .append_target_plaintext(plaintext)
        .accepts_ciphertext_and_tag_ok(|_nonce, mut ciphertext| {
            ciphertext.copy_from_slice(&[2u8; 10]);
            ciphertext.extend([3u8; TAG_LEN]);
            Ok::<_, ()>(ciphertext)
        })
        .build()
        .expect("the closure does not fail")
}

#[test]
fn a_leaf_is_written_as_version_nonce_ciphertext_and_tag() {
    let leaf = written([1u8; 12], vec![0u8; 10]);

    // version(1) ‖ nonce(12) ‖ ciphertext(10) ‖ tag(16)
    let bytes = leaf.as_ref();
    assert_eq!(bytes.len(), 39);
    assert_eq!(bytes[0], WIRE_VERSION);
    assert_eq!(leaf.wire_version(), Some(WIRE_VERSION));
    assert_eq!(&bytes[1..13], &[1u8; 12]);
    assert_eq!(&bytes[13..23], &[2u8; 10]);
    assert_eq!(&bytes[23..], &[3u8; TAG_LEN]);
}

#[test]
fn a_written_leaf_reads_back_in_the_same_order() {
    let leaf = written([1u8; 12], vec![0u8; 10]);

    let (nonce, reader) = leaf
        .into_reader()
        .read_version()
        .expect("the current version")
        .read_nonce::<12>()
        .expect("a whole nonce");
    let plaintext = reader
        .accepts_plaintext_ok(|data| {
            assert_eq!(data.len(), 26);
            assert_eq!(&data[..10], [2u8; 10]);
            assert_eq!(&data[10..], [3u8; TAG_LEN]);
            // Decrypt in place, as aws-lc-rs does.
            data[..10].copy_from_slice(&[0u8; 10]);
            Ok::<_, ()>(10)
        })
        .read()
        .expect("the closure does not fail");

    assert_eq!(nonce.into_inner(), [1u8; 12]);
    assert_eq!(plaintext.risky_unwrap(), vec![0u8; 10]);
}

#[test]
fn wire_version_reads_the_first_byte() {
    // A byte other than WIRE_VERSION shows the peek reads the buffer, and
    // does not return a constant.
    assert_eq!(CipherText::from(vec![7u8, 0, 0]).wire_version(), Some(7));
    assert_eq!(
        CipherText::from(vec![WIRE_VERSION]).wire_version(),
        Some(WIRE_VERSION)
    );
    assert_eq!(CipherText::from(Vec::new()).wire_version(), None);
}

#[test]
fn a_leafs_debug_output_shows_none_of_its_bytes() {
    let leaf = CipherText::from(vec![0xAB; 4]);
    let shown = format!("{leaf:?}");
    assert!(
        !shown.contains("171") && !shown.to_lowercase().contains("ab"),
        "{shown}"
    );
}

mod reading {
    //! The readers work on bytes from anyone, so the exact boundaries must
    //! hold: `read_version` on an empty buffer and on each version, and
    //! `read_nonce` at `N - 1`, `N` and `N + 1` bytes. The first `N` bytes
    //! are the nonce. The rest is carried through unchanged.
    use super::*;

    const N: usize = 4;

    fn versioned(bytes: &'static [u8]) -> VersionedReader {
        let mut buf = vec![WIRE_VERSION];
        buf.extend_from_slice(bytes);
        CipherTextReader(Bytes::from(buf))
            .read_version()
            .expect("the current version")
    }

    #[test]
    fn an_empty_buffer_has_no_version() {
        assert!(CipherTextReader(Bytes::new()).read_version().is_err());
    }

    #[test]
    fn every_other_version_is_refused() {
        for version in 0..=u8::MAX {
            if version == WIRE_VERSION {
                continue;
            }
            let reader = CipherTextReader(Bytes::from(vec![version, 1, 2, 3, 4]));
            assert!(
                reader.read_version().is_err(),
                "version {version} should be refused"
            );
        }
    }

    #[test]
    fn the_version_is_exactly_one_byte() {
        let (nonce, rest) = versioned(&[1, 2, 3, 4, 5])
            .read_nonce::<N>()
            .expect("a whole nonce");
        assert_eq!(nonce.into_inner(), [1, 2, 3, 4]);
        assert_eq!(rest.0.risky_ref(), &vec![5]);
    }

    #[test]
    fn fewer_than_n_bytes_is_refused() {
        assert!(versioned(&[1, 2, 3]).read_nonce::<N>().is_err());
    }

    #[test]
    fn exactly_n_bytes_is_a_nonce_and_nothing_else() {
        let (nonce, rest) = versioned(&[1, 2, 3, 4])
            .read_nonce::<N>()
            .expect("a whole nonce");
        assert_eq!(nonce.into_inner(), [1, 2, 3, 4]);
        assert!(rest.0.risky_ref().is_empty());
    }

    #[test]
    fn the_bytes_after_the_nonce_are_kept() {
        let (nonce, rest) = versioned(&[1, 2, 3, 4, 5, 6])
            .read_nonce::<N>()
            .expect("a whole nonce");
        assert_eq!(nonce.into_inner(), [1, 2, 3, 4]);
        assert_eq!(rest.0.risky_ref(), &vec![5, 6]);
    }
}

#[test]
fn the_closure_is_given_the_nonce_that_the_leaf_stores() {
    let nonce = [7u8; 12];
    let mut given = None;
    let leaf = CipherTextBuilder::new()
        .append_nonce(Nonce::new(nonce))
        .append_target_plaintext(vec![1u8; 4])
        .accepts_ciphertext_and_tag_ok(|nonce, ciphertext| {
            given = Some(*nonce);
            Ok::<_, ()>(ciphertext)
        })
        .build()
        .expect("the closure does not fail");

    assert_eq!(given, Some(nonce), "the closure's nonce");
    let (stored, _) = leaf
        .into_reader()
        .read_version()
        .expect("the version")
        .read_nonce::<12>()
        .expect("the nonce");
    assert_eq!(stored.into_inner(), nonce, "the leaf's nonce");
}
