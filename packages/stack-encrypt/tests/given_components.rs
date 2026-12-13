//! The components of a context that the caller gives at each call.
//!
//! A declaration says the type of a given component with `given::<T>()`. The
//! caller gives the component on the call, with `with_partition` or
//! `with_bind`:
//!
//! | Declaration | Call | Context of the ciphertext |
//! |---|---|---|
//! | `.path(a).partition(given::<TenantId<T>>())` | `.with_partition(TenantId(t))` | `(a, (tenant_id, t))` |
//! | `.path(a).bind(given::<UniqueId<U>>())` | `.with_bind(UniqueId(u))` | `(a, (unique_id, u))` |
//! | Both | Both | `((a, (tenant_id, t)), (unique_id, u))` |
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, CipherText, Error, PlanError, StackCipher, StackCipherText};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// The ciphertext of `encrypted`. It is the one output, under `c`.
fn only_ciphertext(encrypted: StackCipherText) -> StackCipherText {
    match encrypted {
        CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == "c" => {
            entries.remove(0).1
        }
        other => panic!("expected one output under `c`, got: {other:?}"),
    }
}

mod given_a_tenant_and_a_unique_id_from_the_caller {
    use super::*;

    /// [`EMAIL`], encrypted for the tenant 10 and the unique ID 7.
    async fn sealed() -> (StackCipher<RecordingSource>, StackCipherText) {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(10))
            .with_bind(UniqueId(7))
            .await
            .expect("the call seals the value");
        (cipher, encrypted)
    }

    #[tokio::test]
    async fn seals_under_the_path_then_the_tenant_then_the_unique_id() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = cipher
            .decrypt(
                only_ciphertext(encrypted),
                (("users", ("tenant_id", 10u64)), ("unique_id", 7u128)),
            )
            .await;

        assert_eq!(
            opened.expect("the three components in order open the ciphertext"),
            EMAIL,
            "the context should be `((users, (tenant_id, 10)), (unique_id, 7))`"
        );
    }

    #[tokio::test]
    async fn does_not_seal_under_the_values_with_no_names() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = cipher
            .decrypt(only_ciphertext(encrypted), (("users", 10u64), 7u128))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "`((users, 10), 7)` should not open the ciphertext, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_values() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .with_bind(UniqueId(7))
            .await;

        assert_eq!(
            opened.expect("the same values open the value"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_values_in_the_declaration() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(10u64))
            .bind(UniqueId(7u128))
            .decrypt(encrypted, &cipher)
            .await;

        assert_eq!(
            opened.expect("the same values in the declaration open the value"),
            EMAIL,
            "a component from the caller and a component in the declaration should be one component"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_tenant() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(11))
            .with_bind(UniqueId(7))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another tenant, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_unique_id() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .with_bind(UniqueId(8))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another unique ID, got: {opened:?}"
        );
    }
}

mod given_a_value_that_is_encrypted_as_a_column {
    use super::*;

    /// [`EMAIL`], encrypted as the column `users.email`, with no partition.
    async fn sealed() -> (StackCipher<RecordingSource>, StackCipherText) {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the call seals the value");
        (cipher, encrypted)
    }

    #[tokio::test]
    async fn does_not_decrypt_for_a_tenant_with_the_name_of_the_column() {
        let (cipher, encrypted) = sealed().await;

        // The caller chooses the value of this partition. The value is
        // the name of the column.
        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<String>>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(String::from("email")))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a value from the caller should never be in the place of a path, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_a_unique_id_with_the_name_of_the_column() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .bind(given::<UniqueId<String>>())
            .decrypt(encrypted, &cipher)
            .with_bind(UniqueId(String::from("email")))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a value from the caller should never be in the place of a path, got: {opened:?}"
        );
    }
}

mod given_a_tenant_and_a_unique_id_with_one_value {
    use super::*;

    #[tokio::test]
    async fn does_not_decrypt_a_value_of_the_tenant_as_a_value_of_the_unique_id() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(7))
            .await
            .expect("the call seals the value");

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .bind(given::<UniqueId<u64>>())
            .decrypt(encrypted, &cipher)
            .with_bind(UniqueId(7))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "the name of a component should be in the context, got: {opened:?}"
        );
    }
}

mod given_an_empty_value_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn refuses_an_empty_tenant_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<String>>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(String::new()))
            .await
            .err();

        assert!(
            matches!(refused, Some(Error::Plan(PlanError::EmptyComponent))),
            "expected `PlanError::EmptyComponent`, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested for a call that is refused"
        );
    }

    #[tokio::test]
    async fn refuses_an_empty_unique_id_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = ciphertext()
            .path(segment!("users"))
            .bind(given::<UniqueId<String>>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_bind(UniqueId(String::new()))
            .await
            .err();

        assert!(
            matches!(refused, Some(Error::Plan(PlanError::EmptyComponent))),
            "expected `PlanError::EmptyComponent`, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested for a call that is refused"
        );
    }
}
