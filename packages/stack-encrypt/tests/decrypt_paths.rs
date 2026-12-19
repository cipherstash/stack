//! A declaration opens what it sealed.
//!
//! The declaration that encrypts a value decrypts it, so both calls build
//! the context from the same paths. The tests read that context in two
//! places:
//!
//! - the descriptor that the data key is retrieved under;
//! - whether the ciphertext opens. The fake key source does not check a
//!   descriptor, so a different context fails at the AEAD.
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
use stack_encrypt::{
    nonempty, segment, CipherText, EncryptInto as _, Error, PassthroughFrame, StackCipher,
    StackCipherText,
};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// The declaration that seals [`EMAIL`]: a ciphertext under
/// `(users, email)`.
fn users_email() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
       + Encrypts<&'static str, Encrypted = StackCipherText>
       + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
       + Decrypts<String>
       + Decrypts<Option<String>>
       + Decrypts<u64> {
    ciphertext().path(segment!("users")).path(segment!("email"))
}

/// A cipher, and [`EMAIL`] encrypted as [`users_email`] says.
async fn sealed() -> (StackCipher<RecordingSource>, StackCipherText) {
    let (cipher, _) = recording_cipher().await;
    let outputs = users_email()
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration seals the value");
    (cipher, outputs)
}

/// The reason of a refusal of the caller's input.
fn refusal_reason<T>(result: &Result<T, Error>) -> Option<&'static str> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason().map(|reason| reason.as_str()),
        _ => None,
    }
}

mod given_the_declaration_that_sealed_the_value {
    use super::*;

    #[tokio::test]
    async fn opens_the_value() {
        let (cipher, outputs) = sealed().await;

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert_eq!(
            opened.expect("the declaration opens what it sealed"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn opens_the_value_through_its_keyset() {
        let (cipher, outputs) = sealed().await;

        let opened: Result<String, _> = users_email()
            .decrypt(outputs, cipher.default_keyset())
            .await;

        assert_eq!(
            opened.expect("the keyset that sealed the value opens it"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn retrieves_the_key_under_the_first_path_then_the_second() {
        let (cipher, sent) = recording_cipher().await;
        let outputs = users_email()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration seals the value");

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert!(opened.is_ok(), "the declaration should open what it sealed");
        let sent = sent.lock().expect("lock");
        assert_eq!(
            sent.retrieved(),
            sent.generated(),
            "the key should be retrieved under the descriptor it was generated under"
        );
        assert_eq!(
            sent.retrieved(),
            ["users/email"],
            "the paths should be in the order of the calls"
        );
    }
}

mod given_a_declaration_with_other_paths {
    use super::*;

    #[tokio::test]
    async fn does_not_open_under_the_paths_in_the_other_order() {
        let (cipher, outputs) = sealed().await;
        let other = ciphertext().path(segment!("email")).path(segment!("users"));

        let opened: Result<String, _> = other.decrypt(outputs, &cipher).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(email, users)`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_the_first_path_alone() {
        let (cipher, outputs) = sealed().await;
        let other = ciphertext().path(segment!("users"));

        let opened: Result<String, _> = other.decrypt(outputs, &cipher).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `users`, got: {opened:?}"
        );
    }
}

mod given_another_type_to_open_into {
    use super::*;

    #[tokio::test]
    async fn says_that_the_value_is_not_of_that_type() {
        let (cipher, outputs) = sealed().await;

        let opened: Result<u64, _> = users_email().decrypt(outputs, &cipher).await;

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "expected `Error::OpenedType`, got: {opened:?}"
        );
    }
}

mod given_a_tree_that_is_not_a_map_of_outputs {
    use super::*;

    #[tokio::test]
    async fn refuses_before_any_key_is_retrieved() {
        let (cipher, sent) = recording_cipher().await;
        let outputs = users_email()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration seals the value");
        let CipherText::Map(mut entries) = outputs else {
            panic!("the outputs should be a map");
        };
        let (_, ciphertext_alone) = entries.remove(0);

        let opened: Result<String, _> = users_email().decrypt(ciphertext_alone, &cipher).await;

        assert_eq!(
            refusal_reason(&opened),
            Some("outputs_not_map"),
            "a tree that is not a map should be refused as the caller's input"
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be retrieved for a tree that is refused"
        );
    }
}

mod given_outputs_with_no_ciphertext {
    use super::*;

    #[tokio::test]
    async fn refuses_before_any_key_is_retrieved() {
        let (cipher, sent) = recording_cipher().await;
        // A label with no `c`. Outputs with no node at all are the outputs
        // of a null that is not stored: see `given_no_outputs`.
        let outputs = CipherText::Map(vec![(
            String::from("path"),
            CipherText::Label(PassthroughFrame(vec![0])),
        )]);

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert_eq!(
            refusal_reason(&opened),
            Some("no_ciphertext_node"),
            "outputs with no `c` should be refused as the caller's input"
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be retrieved for outputs that are refused"
        );
    }
}

mod given_no_outputs {
    use super::*;

    #[tokio::test]
    async fn opens_a_null_without_retrieving_a_key() {
        let (cipher, sent) = recording_cipher().await;
        let outputs = CipherText::Map(Vec::new());

        let opened: Result<Option<String>, _> = users_email().decrypt(outputs, &cipher).await;

        assert_eq!(
            opened.ok(),
            Some(None),
            "no outputs are a null that is not stored, so they should open as `None`"
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be retrieved, because nothing is sealed"
        );
    }

    #[tokio::test]
    async fn refuses_a_type_that_cannot_be_null() {
        let (cipher, _) = recording_cipher().await;
        let outputs = CipherText::Map(Vec::new());

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert!(
            opened.is_err(),
            "a null should not decrypt into a `String`, got: {opened:?}"
        );
    }
}

mod given_outputs_with_two_ciphertexts {
    use super::*;

    #[tokio::test]
    async fn refuses_before_any_key_is_retrieved() {
        let (cipher, sent) = recording_cipher().await;
        let sealed = || async {
            let outputs = users_email()
                .encrypt(EMAIL, &cipher.default_keyset())
                .await
                .expect("the declaration seals the value");
            let CipherText::Map(mut entries) = outputs else {
                panic!("the outputs should be a map");
            };
            entries.remove(0)
        };
        let outputs = CipherText::Map(vec![sealed().await, sealed().await]);

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert_eq!(
            refusal_reason(&opened),
            Some("repeated_key"),
            "two nodes under `c` should be refused as the caller's input"
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be retrieved for outputs that are refused"
        );
    }
}

mod given_a_value_that_the_cipher_sealed_under_the_same_context {
    use super::*;

    #[tokio::test]
    async fn opens_the_value() {
        let (cipher, _) = recording_cipher().await;
        let sealed = String::from(EMAIL)
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users").with("email"))
            .await
            .expect("the cipher seals the value");
        let outputs = CipherText::Map(vec![("c".to_owned(), sealed)]);

        let opened: Result<String, _> = users_email().decrypt(outputs, &cipher).await;

        assert_eq!(
            opened.expect("the declaration opens a ciphertext of the same context"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }
}
