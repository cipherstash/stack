//! The parts of a context that the caller gives at each call.
//!
//! A declaration says the type of a given part with `given::<T>()`. The
//! caller gives the value on the call, with `with_partition` or
//! `with_bind`:
//!
//! | Declaration | Call | Context of the ciphertext |
//! |---|---|---|
//! | `.path(a).partition(given::<T>())` | `.with_partition(t)` | `(a, t)` |
//! | `.path(a).partition(given::<T>()).bind(given::<R>())` | `.with_partition(t).with_bind(r)` | `((a, t), r)` |
//! | `.partition(given::<S>()).partition(given::<T>())` | `.with_partition((s, t))` | `(s, t)` |
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::given;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
    PathDeclaration as _,
};
use stack_encrypt::{
    segment, CipherText, ContextPiece, Error, IntoContext, MaybeEmpty, PlanError, StackCipher,
    StackCipherText,
};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// The ID of a tenant: a type of the application.
#[derive(Clone, Copy)]
struct TenantId(u64);

impl MaybeEmpty for TenantId {
    fn is_empty(&self) -> bool {
        false
    }
}

impl<'a> IntoContext<'a> for TenantId {
    fn into_context(self) -> ContextPiece<'a> {
        self.0.into_context()
    }
}

/// The ID of a record: a type of the application.
#[derive(Clone, Copy)]
struct RecordId(u128);

impl MaybeEmpty for RecordId {
    fn is_empty(&self) -> bool {
        false
    }
}

impl<'a> IntoContext<'a> for RecordId {
    fn into_context(self) -> ContextPiece<'a> {
        self.0.into_context()
    }
}

/// The ciphertext of `encrypted`. It is the one output, under `c`.
fn only_ciphertext(encrypted: StackCipherText) -> StackCipherText {
    match encrypted {
        CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == "c" => {
            entries.remove(0).1
        }
        other => panic!("expected one output under `c`, got: {other:?}"),
    }
}

mod given_a_tenant_and_a_record_from_the_caller {
    use super::*;

    /// [`EMAIL`], encrypted for the tenant 10 and the record 7.
    async fn sealed() -> (StackCipher<RecordingSource>, StackCipherText) {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId>())
            .bind(given::<RecordId>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(10))
            .with_bind(RecordId(7))
            .await
            .expect("the call seals the value");
        (cipher, encrypted)
    }

    #[tokio::test]
    async fn seals_under_the_path_then_the_tenant_then_the_record() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = cipher
            .decrypt(only_ciphertext(encrypted), (("users", 10u64), 7u128))
            .await;

        assert_eq!(
            opened.expect("`((users, 10), 7)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, 10), 7)`"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_values() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId>())
            .bind(given::<RecordId>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .with_bind(RecordId(7))
            .await;

        assert_eq!(
            opened.expect("the same values open the value"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_tenant() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId>())
            .bind(given::<RecordId>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(11))
            .with_bind(RecordId(7))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another tenant, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_record() {
        let (cipher, encrypted) = sealed().await;

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId>())
            .bind(given::<RecordId>())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .with_bind(RecordId(8))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another record, got: {opened:?}"
        );
    }
}

mod given_one_type_for_a_partition_and_a_bind {
    use super::*;

    #[tokio::test]
    async fn keeps_the_two_values_apart() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = ciphertext()
            .partition(given::<TenantId>())
            .bind(given::<TenantId>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(1))
            .with_bind(TenantId(2))
            .await
            .expect("the call seals the value");

        let opened: Result<String, _> = cipher
            .decrypt(only_ciphertext(encrypted), (1u64, 2u64))
            .await;
        assert_eq!(
            opened.expect("`(1, 2)` opens the ciphertext"),
            EMAIL,
            "the partition should be first, and the bind second"
        );
    }
}

mod given_two_partitions_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn takes_a_tuple_in_the_order_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = ciphertext()
            .path(segment!("users"))
            .partition(given::<&str>())
            .partition(given::<TenantId>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(("eu", TenantId(10)))
            .await
            .expect("the call seals the value");

        let opened: Result<String, _> = cipher
            .decrypt(only_ciphertext(encrypted), (("users", "eu"), 10u64))
            .await;
        assert_eq!(
            opened.expect("`((users, eu), 10)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, eu), 10)`"
        );
    }
}

mod given_an_empty_value_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn refuses_the_call_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = ciphertext()
            .path(segment!("users"))
            .partition(given::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(String::new())
            .await
            .err();

        assert!(
            matches!(refused, Some(Error::Plan(PlanError::EmptyPart))),
            "expected `PlanError::EmptyPart`, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested for a call that is refused"
        );
    }
}
