//! A record: a value with named fields, where each field has a
//! declaration of its own.
//!
//! | Field of `User` | Declaration | Context of the ciphertext |
//! |---|---|---|
//! | `email` | `ciphertext().path(email)` | `((users, email), (tenant_id, t))` |
//! | `id` | In the clear | None |

mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptionDeclaration, ExpectsBind};
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration, RecordDeclaration as _,
};
use stack_encrypt::{segment, CipherText, Decrypt, Encrypt, Error, StackCipher, StackCipherText};
use zeroize::Zeroize;

#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    id: u64,
}

fn ada() -> User {
    User {
        email: String::from("ada@example.com"),
        id: 7,
    }
}

/// The record `users`, for the tenant of each call.
fn users() -> impl EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = ()>
       + DecryptionDeclaration<DecryptPartitions = (TenantId<u64>, ()), DecryptBinds = ()> {
    record()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .field("email", ciphertext().path(segment!("email")))
        .passthrough("id")
}

/// The outputs of the field `name` of an encrypted record.
fn field_of(encrypted: StackCipherText, name: &str) -> StackCipherText {
    match encrypted {
        CipherText::Map(fields) => fields
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, outputs)| outputs)
            .unwrap_or_else(|| panic!("expected the field `{name}` in the encrypted record")),
        other => panic!("expected a map of fields, got: {other:?}"),
    }
}

/// The one output of a field, under `key`.
fn output_of(outputs: StackCipherText, key: &str) -> StackCipherText {
    match outputs {
        CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == key => {
            entries.remove(0).1
        }
        other => panic!("expected one output under `{key}`, got: {other:?}"),
    }
}

mod given_a_struct_and_a_tenant_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn decrypts_into_the_struct_that_it_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the record should encrypt");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .await
            .expect("the record should decrypt");

        assert_eq!(
            opened.email, "ada@example.com",
            "the opened `email` should be the value that was sealed"
        );
        assert_eq!(opened.id, 7, "the `id` in the clear should be read back");
    }

    #[tokio::test]
    async fn seals_a_field_under_the_record_then_the_field_then_the_tenant() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the record should encrypt");

        let opened: Result<String, _> = cipher
            .decrypt(
                output_of(field_of(encrypted, "email"), "c"),
                (("users", "email"), ("tenant_id", 10u64)),
            )
            .await;

        assert_eq!(
            opened.expect("the three components in order open the field"),
            "ada@example.com",
            "the context should be `((users, email), (tenant_id, 10))`"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_tenant() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the record should encrypt");

        let opened: Result<User, _> = users()
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(11))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a record of the tenant 10 should not open for the tenant 11"
        );
    }
}

mod given_a_labelled_unique_id_from_the_caller {
    use super::*;

    /// The record `users`. The caller gives the unique ID to encrypt. The
    /// encrypted record has it as a label.
    fn users() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (UniqueId<u128>, ())>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + ExpectsBind<UniqueId<u128>> {
        record()
            .path(segment!("users"))
            .bind(label(given::<UniqueId<u128>>()))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    }

    async fn encrypted(cipher: &StackCipher<RecordingSource>) -> StackCipherText {
        users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_bind(UniqueId(9))
            .await
            .expect("the record should encrypt")
    }

    #[tokio::test]
    async fn decrypts_with_no_value_from_the_caller() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt under its label");

        assert_eq!(
            opened.email, "ada@example.com",
            "the field should open under the unique ID that its label has"
        );
    }

    #[tokio::test]
    async fn decrypts_when_the_caller_expects_the_unique_id() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<User, _> = users()
            .decrypt(encrypted, &cipher)
            .expect(UniqueId(9u128))
            .await;

        assert!(opened.is_ok(), "the expected unique ID should be accepted");
    }

    #[tokio::test]
    async fn does_not_decrypt_when_the_caller_expects_another_unique_id() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<User, _> = users()
            .decrypt(encrypted, &cipher)
            .expect(UniqueId(10u128))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "a unique ID that the caller does not expect should be refused"
        );
    }
}

mod given_a_value_that_is_not_a_record {
    use super::*;

    #[tokio::test]
    async fn does_not_encrypt_a_scalar() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = users()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await;

        assert!(
            matches!(encrypted, Err(Error::Input(_))),
            "a scalar should be refused as the input of a record"
        );
    }
}
