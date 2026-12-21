//! The shape of the value that each declaration takes, and of the type
//! that it decrypts into.
//!
//! | Declaration | It encrypts | It decrypts into |
//! |---|---|---|
//! | `ciphertext()` | One scalar, or an `Option` of one | A type that is built from one scalar, or an `Option` of one |
//! | A record | A struct with named fields, or a map | A type that is built from a map |
//!
//! The compiler refuses every other shape. `tests/ui/wrong_shape_to_encrypt.rs`
//! and `tests/ui/wrong_shape_to_decrypt.rs` have those calls.
//!
//! The compiler does not check the value of a record's field. A
//! ciphertext that is a field refuses a value that is not one scalar, when
//! the code runs.

mod common;

use std::collections::BTreeMap;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::{
    segment, CipherText, Decrypt, Encrypt, Error, Protected, StackCipher, StackCipherText,
};
use zeroize::Zeroize;

/// The value that the tests seal.
const EMAIL: &str = "ada@example.com";

/// The length of the stored bytes of the sealed value under `c`.
fn sealed_len(outputs: &StackCipherText) -> usize {
    let CipherText::Map(entries) = outputs else {
        panic!("the outputs of a ciphertext should be a map");
    };
    let Some((_, CipherText::Single(sealed))) = entries.iter().find(|(key, _)| key == "c") else {
        panic!("the outputs of a ciphertext should have a sealed value under `c`");
    };
    sealed.to_bytes().len()
}

#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
}

fn ada() -> User {
    User {
        email: String::from(EMAIL),
    }
}

mod given_a_ciphertext {
    use super::*;

    #[tokio::test]
    async fn decrypts_an_option_that_has_a_value_into_an_option_with_the_value() {
        let (cipher, _) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let encrypted = email()
            .encrypt(Some(EMAIL), &cipher.default_keyset())
            .await
            .expect("an `Option` with a scalar should encrypt");

        let opened: Option<String> = email()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the ciphertext should decrypt into an `Option`");

        assert_eq!(opened.as_deref(), Some(EMAIL));
    }

    #[tokio::test]
    async fn decrypts_an_option_that_has_no_value_into_an_option_with_none() {
        let (cipher, _) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let encrypted = email()
            .encrypt(None::<String>, &cipher.default_keyset())
            .await
            .expect("an `Option` with no value should encrypt");

        let opened: Option<String> = email()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the ciphertext should decrypt into an `Option`");

        assert_eq!(opened, None);
    }

    #[tokio::test]
    async fn seals_an_option_of_text_that_has_no_value_as_long_as_an_empty_text() {
        let (cipher, recorder) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let encrypted = email()
            .encrypt(None::<String>, &keyset)
            .await
            .expect("an `Option` with no value should encrypt");
        let empty = email()
            .encrypt(Some(String::new()), &keyset)
            .await
            .expect("an empty text should encrypt");

        assert_eq!(
            sealed_len(&encrypted),
            sealed_len(&empty),
            "the null of text should be as long as an empty text"
        );
        assert_eq!(
            recorder.lock().expect("lock").generated().len(),
            2,
            "the null should request a key, as the empty text does"
        );
    }

    #[tokio::test]
    async fn seals_an_option_of_a_number_that_has_no_value_as_a_typed_null() {
        let (cipher, _) = recording_cipher().await;
        let age = || ciphertext().path(segment!("users")).path(segment!("age"));
        let keyset = cipher.default_keyset();
        let encrypted = age()
            .encrypt(None::<u32>, &keyset)
            .await
            .expect("an `Option` with no value should encrypt");
        let a_value = age()
            .encrypt(Some(7u32), &keyset)
            .await
            .expect("an `Option` with a value should encrypt");

        assert_eq!(
            sealed_len(&encrypted),
            sealed_len(&a_value),
            "a typed null should be as long as a sealed value of its type"
        );
        let opened: Option<u32> = age()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the typed null should decrypt into an `Option`");
        assert_eq!(opened, None, "a typed null should decrypt into `None`");
    }

    #[tokio::test]
    async fn seals_an_option_of_a_bool_that_has_no_value_as_the_null_leaf() {
        let (cipher, _) = recording_cipher().await;
        let verified = || {
            ciphertext()
                .path(segment!("users"))
                .path(segment!("verified"))
        };
        let keyset = cipher.default_keyset();
        let encrypted = verified()
            .encrypt(None::<bool>, &keyset)
            .await
            .expect("an `Option` with no value should encrypt");
        let a_value = verified()
            .encrypt(Some(true), &keyset)
            .await
            .expect("an `Option` with a value should encrypt");

        assert_eq!(
            sealed_len(&encrypted),
            sealed_len(&a_value),
            "the null leaf should be as long as a sealed bool"
        );
        let opened: Option<bool> = verified()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the null leaf should decrypt into an `Option`");
        assert_eq!(opened, None, "the null leaf should decrypt into `None`");
    }

    #[tokio::test]
    async fn encrypts_an_option_by_reference_as_it_encrypts_the_option() {
        let (cipher, _) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let has_a_value = Some(String::from(EMAIL));
        let has_none = None::<String>;
        let keyset = cipher.default_keyset();
        let from_a_value = email()
            .encrypt(&has_a_value, &keyset)
            .await
            .expect("an `Option` by reference should encrypt");
        let from_none = email()
            .encrypt(&has_none, &keyset)
            .await
            .expect("an `Option` with no value, by reference, should encrypt");

        let opened_value: Option<String> = email()
            .decrypt(from_a_value, &cipher)
            .await
            .expect("the ciphertext should decrypt");
        let opened_none: Option<String> = email()
            .decrypt(from_none, &cipher)
            .await
            .expect("the ciphertext should decrypt");

        assert_eq!((opened_value, opened_none), (has_a_value, has_none));
    }

    #[tokio::test]
    async fn encrypts_a_protected_option_as_it_encrypts_the_option() {
        let (cipher, _) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let from_a_value = email()
            .encrypt(Protected::new(Some(String::from(EMAIL))), &keyset)
            .await
            .expect("a protected `Option` should encrypt");
        let from_none = email()
            .encrypt(Protected::new(None::<String>), &keyset)
            .await
            .expect("a protected `Option` with no value should encrypt");

        let opened_value: Option<String> = email()
            .decrypt(from_a_value, &cipher)
            .await
            .expect("the ciphertext should decrypt");
        let opened_none: Option<String> = email()
            .decrypt(from_none, &cipher)
            .await
            .expect("the ciphertext should decrypt");

        assert_eq!(
            (opened_value.as_deref(), opened_none),
            (Some(EMAIL), None),
            "a protected `Option` should decrypt as the `Option` inside it"
        );
    }

    #[tokio::test]
    async fn decrypts_a_scalar_into_an_option_with_the_value() {
        let (cipher, _) = recording_cipher().await;
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));
        let encrypted = email()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("a scalar should encrypt");

        let opened: Option<String> = email()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the ciphertext should decrypt into an `Option`");

        assert_eq!(opened.as_deref(), Some(EMAIL));
    }
}

mod given_a_record {
    use super::*;

    #[tokio::test]
    async fn encrypts_a_struct_by_reference_as_it_encrypts_the_struct() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
        };
        let user = ada();
        let encrypted = users()
            .encrypt(&user, &cipher.default_keyset())
            .await
            .expect("a struct by reference should encrypt");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt into the struct");

        assert_eq!(opened.email, user.email);
    }

    #[tokio::test]
    async fn encrypts_a_protected_struct_as_it_encrypts_the_struct() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
        };
        let encrypted = users()
            .encrypt(Protected::new(ada()), &cipher.default_keyset())
            .await
            .expect("a protected struct should encrypt");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt into the struct");

        assert_eq!(
            opened.email, EMAIL,
            "a protected struct should decrypt as the struct inside it"
        );
    }

    #[tokio::test]
    async fn encrypts_a_map_as_it_encrypts_a_struct_with_the_same_fields() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
        };
        let encrypted = users()
            .encrypt(BTreeMap::from([("email", EMAIL)]), &cipher.default_keyset())
            .await
            .expect("a map should encrypt");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt into the struct");

        assert_eq!(opened.email, EMAIL);
    }
}

mod given_a_ciphertext_that_is_a_field_of_a_record {
    use super::*;

    /// Why the record `users` refuses `value`, and how many key requests
    /// the call made.
    async fn refusal_of(value: impl recipher_aead::EncryptMap) -> (Option<Reason>, usize) {
        let (cipher, sent) = recording_cipher().await;
        let refused = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .encrypt(value, &cipher.default_keyset())
            .await;
        let reason = match &refused {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        };
        let requests = sent.lock().expect("the recorded requests").generate.len();
        (reason, requests)
    }

    #[tokio::test]
    async fn refuses_a_sequence_in_the_field_as_not_a_scalar() {
        let refused = refusal_of(BTreeMap::from([("email", vec![EMAIL])])).await;

        assert_eq!(
            refused,
            (Some(Reason::NotAScalar), 0),
            "a sequence is not one scalar, and a refused call asks for no key"
        );
    }

    #[tokio::test]
    async fn refuses_a_struct_in_the_field_as_not_a_scalar() {
        let refused = refusal_of(BTreeMap::from([("email", ada())])).await;

        assert_eq!(
            refused,
            (Some(Reason::NotAScalar), 0),
            "a struct is not one scalar, and a refused call asks for no key"
        );
    }

    /// The field that the record `users` names when it refuses `value`.
    async fn field_named_for(value: impl recipher_aead::EncryptMap) -> Option<String> {
        let (cipher, _) = recording_cipher().await;
        let refused = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .encrypt(value, &cipher.default_keyset())
            .await;
        match &refused {
            Err(Error::Input(refusal)) => refusal.field().map(str::to_owned),
            _ => None,
        }
    }

    #[tokio::test]
    async fn names_the_field_that_has_a_sequence() {
        let field = field_named_for(BTreeMap::from([("email", vec![EMAIL])])).await;

        assert_eq!(field.as_deref(), Some("email"));
    }

    #[tokio::test]
    async fn names_the_field_that_has_a_map() {
        let nested = BTreeMap::from([("home", EMAIL)]);

        let field = field_named_for(BTreeMap::from([("email", nested)])).await;

        assert_eq!(field.as_deref(), Some("email"));
    }

    #[tokio::test]
    async fn seals_a_none_in_the_field_as_a_null() {
        #[derive(Decrypt, Zeroize)]
        struct MaybeEmail {
            email: Option<String>,
        }
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
        };
        let encrypted = users()
            .encrypt(
                BTreeMap::from([("email", None::<String>)]),
                &cipher.default_keyset(),
            )
            .await
            .expect("a `None` in a field with a ciphertext should encrypt");

        let opened: MaybeEmail = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt");

        assert_eq!(opened.email, None);
    }
}

// A ciphertext once sealed a sequence as a tree of leaves, under `c`. No
// declaration writes that form now. The tests below say what decryption
// does with a stored value of that form.
mod given_a_stored_ciphertext_that_is_a_sequence {
    use super::*;

    /// The tags, sealed as one tree under `c`, with the context
    /// `(users, tags)`.
    async fn stored(cipher: &StackCipher<RecordingSource>) -> StackCipherText {
        let tree = cipher
            .default_keyset()
            .encrypt_tree(vec!["admin", "staff"], ("users", "tags"))
            .await
            .expect("the sequence should be sealed as a tree");
        CipherText::Map(vec![(String::from("c"), tree)])
    }

    #[tokio::test]
    async fn does_not_open_into_a_scalar() {
        let (cipher, _) = recording_cipher().await;
        let stored = stored(&cipher).await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .path(segment!("tags"))
            .decrypt(stored, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "a sequence should not open as text, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn opens_into_a_sequence_as_a_field_of_a_record() {
        #[derive(Decrypt, Zeroize)]
        struct Tagged {
            tags: Vec<String>,
        }
        let (cipher, _) = recording_cipher().await;
        let record_of = CipherText::Map(vec![(String::from("tags"), stored(&cipher).await)]);

        let opened: Tagged = record()
            .path(segment!("users"))
            .field("tags", ciphertext().path(segment!("tags")))
            .decrypt(record_of, &cipher)
            .await
            .expect("the stored sequence should still open");

        assert_eq!(opened.tags, ["admin", "staff"]);
    }
}
