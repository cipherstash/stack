//! The key context of a field of a record, wherever its path is stated.
//!
//! The field `email` of the record `users` can be declared in two forms:
//!
//! | Form | Declaration |
//! |---|---|
//! | On the record | `record().path(users).field("email", ciphertext().path(email))` |
//! | Alone | `ciphertext().path(users).path(email)` |
//!
//! Each form has the context `(users, email)`. So each form requests its
//! key under the descriptor `users/email`, and seals under the same
//! additional authenticated data (AAD). A value sealed by one form opens
//! under the other, on the tree route and on the typed route. A partition
//! gives the same context in each form, when the record and the lone
//! ciphertext state the same one.

mod common;

use common::recording_cipher;
use stack_encrypt::context::{given, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::output::{Encrypted, Entry, HCons, HList, HNil, Map, Path, UnderContext};
use stack_encrypt::{segment, CipherText, Decrypt, Encrypt, StackCipherText};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
}

fn ada() -> User {
    User {
        email: "ada@example.com".to_owned(),
    }
}

/// The typed output of a record with the one field `email`, and no label.
type UserOutput = UnderContext<HNil, Map<HList![Entry<Encrypted<String>>]>>;

/// The outputs of the field `email` of a record that the tree route stored.
fn email_of(stored: StackCipherText) -> StackCipherText {
    let CipherText::Map(fields) = stored else {
        panic!("a record should store a map");
    };
    fields
        .into_iter()
        .find_map(|(name, outputs)| (name == "email").then_some(outputs))
        .expect("the record should store the field `email`")
}

/// `stored`, a record that the tree route stored, with the outputs of its
/// field `email` replaced by `email`.
fn with_email(stored: StackCipherText, email: StackCipherText) -> StackCipherText {
    let CipherText::Map(mut fields) = stored else {
        panic!("a record should store a map");
    };
    let (_, outputs) = fields
        .iter_mut()
        .find(|(name, _)| name == "email")
        .expect("the record should store the field `email`");
    *outputs = email;
    CipherText::Map(fields)
}

/// The value of the field `email` of the typed output of a record.
fn typed_email_of(stored: UserOutput) -> Encrypted<String> {
    let (_, HNil, map) = stored.into_parts();
    let HCons(email, HNil) = map.into_entries();
    email.into_parts().1
}

/// `email` as the typed output of a record that states no path and no
/// label.
fn typed_with_email(email: Encrypted<String>) -> UserOutput {
    UnderContext::new(
        Path::default(),
        HNil,
        Map::new(HCons(Entry::new("email", email), HNil)),
    )
}

/// The tests of one partition. `$partition` is the call that states the
/// partition, or nothing. The record states the partition before its
/// field, and the lone ciphertext states it after its path. `$given` is the
/// call that gives the value of a `given` partition, or nothing. Each call
/// of a test ends with `$given`.
macro_rules! one_key_context {
    ($scenario:ident, [$($partition:tt)*], [$($given:tt)*]) => {
        mod $scenario {
            use super::*;

            /// The field `email`, in a record that states the path `users`.
            macro_rules! on_the_record {
                () => {
                    record()
                        .path(segment!("users"))
                        $($partition)*
                        .field("email", ciphertext().of::<String>().path(segment!("email")))
                };
            }

            /// The field `email`, as a ciphertext alone with the whole path.
            macro_rules! alone {
                () => {
                    ciphertext()
                        .of::<String>()
                        .path(segment!("users"))
                        .path(segment!("email"))
                        $($partition)*
                };
            }

            #[tokio::test]
            async fn seals_under_one_context_in_each_form() {
                let (cipher, _) = recording_cipher().await;
                let keyset = cipher.default_keyset();

                let on_the_record = on_the_record!()
                    .encrypt(ada(), &keyset)
                    $($given)*
                    .pending()
                    .context();
                let alone = alone!()
                    .encrypt(ada().email, &keyset)
                    $($given)*
                    .pending()
                    .context();

                assert_eq!(
                    on_the_record, alone,
                    "the field on the record and the ciphertext alone should have one context"
                );
            }

            #[tokio::test]
            async fn requests_its_key_under_one_descriptor_in_each_form() {
                let (record_cipher, record_sent) = recording_cipher().await;
                let (alone_cipher, alone_sent) = recording_cipher().await;

                on_the_record!()
                    .encrypt(ada(), &record_cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the record should seal the field");
                alone!()
                    .encrypt(ada().email, &alone_cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the ciphertext alone should seal the value");

                let on_the_record = record_sent.lock().expect("the lock").generated();
                let alone = alone_sent.lock().expect("the lock").generated();
                assert_eq!(on_the_record.len(), 1, "the record should request one key");
                assert_eq!(
                    on_the_record, alone,
                    "the two forms should generate the key under one descriptor"
                );
            }

            #[tokio::test]
            async fn opens_a_value_sealed_alone_as_the_field_on_the_tree_route() {
                let (cipher, _) = recording_cipher().await;
                let keyset = cipher.default_keyset();
                let sealed_alone = alone!()
                    .encrypt(ada().email, &keyset)
                    $($given)*
                    .await
                    .expect("the ciphertext alone should seal the value");
                let stored = on_the_record!()
                    .encrypt(User { email: "grace@example.com".to_owned() }, &keyset)
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: User = on_the_record!()
                    .decrypt(with_email(stored, sealed_alone), &cipher)
                    $($given)*
                    .await
                    .expect("the record should open the value sealed alone");

                assert_eq!(opened, ada(), "the field should open to the value sealed alone");
            }

            #[tokio::test]
            async fn opens_the_field_alone_on_the_tree_route() {
                let (cipher, _) = recording_cipher().await;
                let stored = on_the_record!()
                    .encrypt(ada(), &cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: String = alone!()
                    .decrypt(email_of(stored), &cipher)
                    $($given)*
                    .await
                    .expect("the ciphertext alone should open the field");

                assert_eq!(opened, ada().email, "the ciphertext alone should open the field");
            }

            #[tokio::test]
            async fn opens_a_value_sealed_alone_as_the_field_on_the_typed_route() {
                let (cipher, _) = recording_cipher().await;
                let sealed_alone: Encrypted<String> = alone!()
                    .encrypt(ada().email, &cipher.default_keyset())
                    .typed()
                    $($given)*
                    .await
                    .expect("the ciphertext alone should seal the value");

                let opened: User = on_the_record!()
                    .decrypt_typed(typed_with_email(sealed_alone), &cipher)
                    $($given)*
                    .await
                    .expect("the record should open the value sealed alone");

                assert_eq!(opened, ada(), "the field should open to the value sealed alone");
            }

            #[tokio::test]
            async fn opens_the_field_alone_on_the_typed_route() {
                let (cipher, _) = recording_cipher().await;
                let stored: UserOutput = on_the_record!()
                    .encrypt(ada(), &cipher.default_keyset())
                    .typed()
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: String = alone!()
                    .decrypt_typed(typed_email_of(stored), &cipher)
                    $($given)*
                    .await
                    .expect("the ciphertext alone should open the field");

                assert_eq!(opened, ada().email, "the ciphertext alone should open the field");
            }
        }
    };
}

one_key_context!(given_no_partition, [], []);

one_key_context!(
    given_a_partition_that_the_caller_gives,
    [.partition(given::<TenantId<u64>>())],
    [.with_partition(TenantId(7))]
);

one_key_context!(
    given_a_partition_in_the_declaration,
    [.partition(TenantId(7u64))],
    []
);

/// The fake key source does not check a descriptor. These tests show that
/// the AAD is checked: a value sealed under another path does not open as
/// the field.
mod given_a_value_sealed_under_another_path {
    use super::*;

    #[tokio::test]
    async fn does_not_open_as_the_field() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .of::<String>()
            .path(segment!("users"))
            .path(segment!("name"))
            .encrypt(ada().email, &keyset)
            .await
            .expect("the ciphertext alone should seal the value");
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
        };
        let stored = users()
            .encrypt(ada(), &keyset)
            .await
            .expect("the record should seal the field");

        let refused: Result<User, _> = users().decrypt(with_email(stored, name), &cipher).await;

        assert!(
            matches!(refused, Err(stack_encrypt::Error::Aead)),
            "a value sealed under another path should not open, got: {refused:?}"
        );
    }
}
