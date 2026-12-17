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

mod common;

use std::collections::BTreeMap;

use common::recording_cipher;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::{segment, Decrypt, Encrypt, Protected};
use zeroize::Zeroize;

/// The value that the tests seal.
const EMAIL: &str = "ada@example.com";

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
