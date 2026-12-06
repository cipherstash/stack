use super::*;
use recipher_aead::tags;
use vitaminc_protected::{Controlled, Protected};

fn key(byte: u8) -> CipherKey {
    CipherKey::new(&[byte; 32]).expect("a 32-byte key")
}

fn aad() -> Context<'static> {
    Context::from_encoded(b"ctx".as_slice())
}

fn sealed(key: &CipherKey, plaintext: &[u8], aad: &Context<'_>) -> LocalCipherText {
    let mut nonces = Nonces::new().expect("seeded");
    seal(key, &mut nonces, Protected::new(plaintext.to_vec()), aad).expect("sealed")
}

#[test]
fn a_sealed_leaf_opens_to_its_plaintext() {
    let key = key(1);
    let leaf = sealed(&key, b"hello", &aad());
    let opened = open(&key, leaf, &aad()).expect("opens");
    assert_eq!(opened.risky_ref(), b"hello");
}

#[test]
fn an_empty_plaintext_seals_and_opens() {
    let key = key(1);
    let leaf = sealed(&key, b"", &aad());
    assert_eq!(leaf.as_ref().len(), 1 + NONCE_LEN + 16);
    assert!(open(&key, leaf, &aad())
        .expect("opens")
        .risky_ref()
        .is_empty());
}

#[test]
fn a_leaf_does_not_open_under_another_aad() {
    let key = key(2);
    let leaf = sealed(&key, b"hello", &aad());
    assert!(open(&key, leaf, &Context::from_encoded(b"other".as_slice())).is_err());
}

#[test]
fn a_leaf_does_not_open_under_another_key() {
    let leaf = sealed(&key(3), b"hello", &aad());
    assert!(open(&key(4), leaf, &aad()).is_err());
}

#[test]
fn a_leaf_is_the_version_the_nonce_and_the_ciphertext_with_its_tag() {
    let leaf = sealed(&key(5), b"hello", &aad());
    assert_eq!(WIRE_VERSION, 2);
    assert_eq!(leaf.wire_version(), Some(WIRE_VERSION));
    assert_eq!(leaf.as_ref().len(), 1 + NONCE_LEN + b"hello".len() + 16);
}

#[test]
fn a_leaf_with_a_changed_version_does_not_open() {
    // The reader refuses the version, and a version it accepted would
    // still fail the tag, because the version is bound into the AAD.
    let key = key(6);
    let mut bytes = sealed(&key, b"x", &aad()).as_ref().to_vec();
    bytes[0] ^= 0x02;
    assert!(open(&key, LocalCipherText::from(bytes), &aad()).is_err());
}

#[test]
fn a_change_to_any_byte_stops_the_leaf_opening() {
    let key = key(7);
    let bytes = sealed(&key, b"hello", &aad()).as_ref().to_vec();
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        assert!(
            open(&key, LocalCipherText::from(changed), &aad()).is_err(),
            "a change at byte {index} should be refused"
        );
    }
}

#[test]
fn a_truncated_or_extended_leaf_does_not_open() {
    let key = key(8);
    let bytes = sealed(&key, b"hello", &aad()).as_ref().to_vec();
    for len in 0..bytes.len() {
        let leaf = LocalCipherText::from(bytes[..len].to_vec());
        assert!(
            open(&key, leaf, &aad()).is_err(),
            "{len} bytes should be refused"
        );
    }
    let mut extended = bytes;
    extended.push(0);
    assert!(open(&key, LocalCipherText::from(extended), &aad()).is_err());
}

#[test]
fn each_leaf_of_one_call_has_its_own_nonce() {
    let key = key(9);
    let mut nonces = Nonces::new().expect("seeded");
    let mut seal_hello = || {
        seal(&key, &mut nonces, Protected::new(b"hello".to_vec()), &aad())
            .expect("sealed")
            .as_ref()
            .to_vec()
    };
    let a = seal_hello();
    let b = seal_hello();
    assert_ne!(a[1..1 + NONCE_LEN], b[1..1 + NONCE_LEN]);
    assert_ne!(a, b);
}

mod version_1 {
    //! Version 1 leaves came from two writers that cannot be told apart:
    //! one sealed tagged scalars, and the other raw bytes. `open` refuses
    //! every version 1 leaf, so neither is read as the other.
    use super::*;

    /// Seal a leaf as version 1 was sealed: version 1 in front, and
    /// version 1 bound into the AAD.
    fn sealed_as_version_1(key: &CipherKey, plaintext: &[u8], aad: &Context<'_>) -> Vec<u8> {
        let nonce = [7u8; NONCE_LEN];
        let mut buf = plaintext.to_vec();
        key.seal(&nonce, aad.for_leaf(1).as_bytes(), &mut buf)
            .expect("sealed");
        let mut leaf = vec![1];
        leaf.extend_from_slice(&nonce);
        leaf.extend(buf);
        leaf
    }

    #[test]
    fn a_raw_string_leaf_is_refused() {
        // `\n` is the tag of a string, so read as a tagged scalar this
        // would open as "hello".
        let key = key(10);
        let leaf = sealed_as_version_1(&key, b"\nhello", &Context::empty());
        assert!(open(&key, LocalCipherText::from(leaf), &Context::empty()).is_err());
    }

    #[test]
    fn a_tagged_leaf_is_refused() {
        let key = key(11);
        let leaf = sealed_as_version_1(&key, &[tags::STRING, b'h', b'i'], &aad());
        assert!(open(&key, LocalCipherText::from(leaf), &aad()).is_err());
    }
}

mod backend {
    //! The backend on its own. The same tests run on aws-lc-rs on native
    //! targets, and on RustCrypto with the `stack_encrypt_rust_crypto` cfg
    //! or on wasm32.
    use super::super::{CipherKey, NONCE_LEN};

    fn fixed_key() -> [u8; 32] {
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]
    }

    fn fixed_nonce() -> [u8; NONCE_LEN] {
        [
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
        ]
    }

    /// Both backends must give the bytes in `EXPECTED` for these inputs.
    /// The plaintext is not a whole number of blocks, so the partial last
    /// block is covered.
    #[test]
    fn both_backends_give_the_same_bytes() {
        let plaintext = b"vitaminc cross-backend parity vector";
        let aad = b"vitaminc-encrypt KAT v1";

        // Ciphertext (36 bytes) ‖ GCM tag (16 bytes), from an RFC 5116
        // AES-256-GCM implementation. aws-lc-rs and RustCrypto's aes-gcm
        // both give these bytes.
        const EXPECTED: [u8; 52] = [
            0x90, 0x71, 0x08, 0x4c, 0x28, 0xa2, 0x6c, 0xdc, 0x42, 0x06, 0xf5, 0xbc, 0x74, 0x09,
            0xed, 0xbc, 0x11, 0xcf, 0x32, 0x75, 0xfc, 0xd3, 0x62, 0x1c, 0xfd, 0x7c, 0x4f, 0xf2,
            0x06, 0x8b, 0x03, 0x64, 0xb1, 0x02, 0x28, 0x8d, 0xed, 0x9a, 0xa3, 0xcf, 0x46, 0x3d,
            0xa6, 0xb2, 0x0e, 0x7f, 0x86, 0x23, 0x76, 0x7a, 0xfb, 0x0a,
        ];

        let key = CipherKey::new(&fixed_key()).expect("key");
        let mut sealed = plaintext.to_vec();
        key.seal(&fixed_nonce(), aad, &mut sealed).expect("seal");
        assert_eq!(
            sealed,
            EXPECTED.as_slice(),
            "the ciphertext and tag changed"
        );

        let len = key.open(&fixed_nonce(), aad, &mut sealed).expect("open");
        assert_eq!(&sealed[..len], plaintext);
    }

    fn round_trip(plaintext: &[u8], aad: &[u8]) {
        let key = CipherKey::new(&fixed_key()).expect("key");
        let mut buf = plaintext.to_vec();
        key.seal(&fixed_nonce(), aad, &mut buf).expect("seal");
        let len = key.open(&fixed_nonce(), aad, &mut buf).expect("open");
        assert_eq!(&buf[..len], plaintext);
    }

    #[test]
    fn round_trips() {
        round_trip(b"hello world", b"");
        round_trip(b"hello world", b"associated data");
        round_trip(b"", b"some aad");
        // 200 bytes: several blocks and a partial one.
        round_trip(&(0..200u8).collect::<Vec<_>>(), b"multi-block aad");
    }

    #[test]
    fn open_refuses_another_aad_key_or_changed_ciphertext() {
        let key = CipherKey::new(&fixed_key()).expect("key");
        let mut sealed = b"payload".to_vec();
        key.seal(&fixed_nonce(), b"aad", &mut sealed).expect("seal");

        assert!(key
            .open(&fixed_nonce(), b"other", &mut sealed.clone())
            .is_err());

        let mut other_key = fixed_key();
        other_key[0] ^= 0xff;
        let other_key = CipherKey::new(&other_key).expect("key");
        assert!(other_key
            .open(&fixed_nonce(), b"aad", &mut sealed.clone())
            .is_err());

        let mut changed = sealed;
        changed[0] ^= 0x01;
        assert!(key.open(&fixed_nonce(), b"aad", &mut changed).is_err());
    }

    #[test]
    fn a_seal_that_fails_leaves_no_plaintext_in_the_buffer() {
        let key = CipherKey::new(&fixed_key()).expect("key");
        let short_nonce = [0u8; NONCE_LEN - 1];
        let mut buf = b"payload".to_vec();

        assert!(
            key.seal(&short_nonce, b"", &mut buf).is_err(),
            "a nonce of the wrong length should be refused"
        );
        assert!(
            buf.is_empty(),
            "the buffer should be wiped and cleared, length {}",
            buf.len()
        );
    }
}
