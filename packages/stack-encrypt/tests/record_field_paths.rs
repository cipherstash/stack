//! The key context of a field of a record, wherever its path is stated.
//!
//! The field `email` of the table `users` can be declared in three forms:
//!
//! | Form | Declaration |
//! |---|---|
//! | On the record | `record().path(users).field("email", ciphertext().path(email))` |
//! | Alone | `ciphertext().path(users).path(email)` |
//! | On the field | `record().field("email", ciphertext().path(users).path(email))` |
//!
//! Each form has the context `(users, email)`. So each form requests its
//! key under the descriptor `users/email`, and seals under the same
//! additional authenticated data (AAD). A partition gives the same context
//! in each form, when the record and the lone ciphertext state the same
//! one.
//!
//! On the tree route, a value sealed by one form opens under another. On
//! the typed route, it does so when no segment of the path is a label. With
//! a labelled path, the typed outputs of the two records have different
//! shapes. So on the typed route, each record refuses the output of the
//! other: `given_a_labelled_path` has those tests.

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

            /// The field `email`, in a record that states no path. The field
            /// states the whole path.
            macro_rules! on_the_field {
                () => {
                    record()
                        $($partition)*
                        .field(
                            "email",
                            ciphertext()
                                .of::<String>()
                                .path(segment!("users"))
                                .path(segment!("email")),
                        )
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

                let on_the_field = on_the_field!()
                    .encrypt(ada(), &keyset)
                    $($given)*
                    .pending()
                    .context();

                assert_eq!(
                    on_the_record, alone,
                    "the field on the record and the ciphertext alone should have one context"
                );
                assert_eq!(
                    on_the_field, alone,
                    "the field with the whole path and the ciphertext alone should have one context"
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

                let (field_cipher, field_sent) = recording_cipher().await;
                on_the_field!()
                    .encrypt(ada(), &field_cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the record with no path should seal the field");

                let on_the_record = record_sent.lock().expect("the lock").generated();
                let alone = alone_sent.lock().expect("the lock").generated();
                let on_the_field = field_sent.lock().expect("the lock").generated();
                assert_eq!(on_the_record.len(), 1, "the record should request one key");
                assert_eq!(
                    on_the_record, alone,
                    "the field on the record and the ciphertext alone should generate the key under one descriptor"
                );
                assert_eq!(
                    on_the_field, alone,
                    "the field with the whole path and the ciphertext alone should generate the key under one descriptor"
                );
            }

            #[tokio::test]
            async fn opens_a_record_with_a_path_as_a_record_with_no_path_on_the_tree_route() {
                let (cipher, _) = recording_cipher().await;
                let row = on_the_record!()
                    .encrypt(ada(), &cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: User = on_the_field!()
                    .decrypt(row, &cipher)
                    $($given)*
                    .await
                    .expect("the record with no path should open the record with a path");

                assert_eq!(opened, ada(), "the record should open to the sealed value");
            }

            #[tokio::test]
            async fn opens_a_record_with_no_path_as_a_record_with_a_path_on_the_typed_route() {
                let (cipher, _) = recording_cipher().await;
                let row: UserOutput = on_the_field!()
                    .encrypt(ada(), &cipher.default_keyset())
                    .typed()
                    $($given)*
                    .await
                    .expect("the record with no path should seal the field");

                let opened: User = on_the_record!()
                    .decrypt_typed(row, &cipher)
                    $($given)*
                    .await
                    .expect("the record with a path should open the record with no path");

                assert_eq!(opened, ada(), "the record should open to the sealed value");
            }

            #[tokio::test]
            async fn opens_a_value_sealed_alone_as_the_field_with_the_whole_path() {
                let (cipher, _) = recording_cipher().await;
                let keyset = cipher.default_keyset();
                let sealed_alone = alone!()
                    .encrypt(ada().email, &keyset)
                    $($given)*
                    .await
                    .expect("the ciphertext alone should seal the value");
                let typed_alone: Encrypted<String> = alone!()
                    .encrypt(ada().email, &keyset)
                    .typed()
                    $($given)*
                    .await
                    .expect("the ciphertext alone should seal the value");
                let row = on_the_field!()
                    .encrypt(User { email: "grace@example.com".to_owned() }, &keyset)
                    $($given)*
                    .await
                    .expect("the record with no path should seal the field");

                let by_the_tree: User = on_the_field!()
                    .decrypt(with_email(row, sealed_alone), &cipher)
                    $($given)*
                    .await
                    .expect("the record with no path should open the value sealed alone");
                let by_the_types: User = on_the_field!()
                    .decrypt_typed(typed_with_email(typed_alone), &cipher)
                    $($given)*
                    .await
                    .expect("the record with no path should open the typed value sealed alone");

                assert_eq!(by_the_tree, ada(), "the tree route should open the value sealed alone");
                assert_eq!(by_the_types, ada(), "the typed route should open the value sealed alone");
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
                let row = on_the_record!()
                    .encrypt(User { email: "grace@example.com".to_owned() }, &keyset)
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: User = on_the_record!()
                    .decrypt(with_email(row, sealed_alone), &cipher)
                    $($given)*
                    .await
                    .expect("the record should open the value sealed alone");

                assert_eq!(opened, ada(), "the field should open to the value sealed alone");
            }

            #[tokio::test]
            async fn opens_the_field_alone_on_the_tree_route() {
                let (cipher, _) = recording_cipher().await;
                let row = on_the_record!()
                    .encrypt(ada(), &cipher.default_keyset())
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: String = alone!()
                    .decrypt(email_of(row), &cipher)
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
                let row: UserOutput = on_the_record!()
                    .encrypt(ada(), &cipher.default_keyset())
                    .typed()
                    $($given)*
                    .await
                    .expect("the record should seal the field");

                let opened: String = alone!()
                    .decrypt_typed(typed_email_of(row), &cipher)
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
        let row = users()
            .encrypt(ada(), &keyset)
            .await
            .expect("the record should seal the field");

        let refused: Result<User, _> = users().decrypt(with_email(row, name), &cipher).await;

        assert!(
            matches!(refused, Err(stack_encrypt::Error::Aead)),
            "a value sealed under another path should not open, got: {refused:?}"
        );
    }
}

/// With a labelled path, the two forms of a record seal the field under one
/// key context. But their typed outputs have different shapes. The record
/// with a path stores `[users]` around its map and `[email]` on the field.
/// The record with no path stores an empty path around its map and
/// `[users, email]` on the field.
///
/// So on the typed route, each form refuses the output of the other before
/// any key request. The tree route stores the whole path on the field in
/// both forms, so it opens either.
mod given_a_labelled_path {
    use super::*;
    use stack_encrypt::context::label;
    use stack_encrypt::error::refusal::Reason;
    use stack_encrypt::Error;

    /// The field `email`, in a record that states the labelled path
    /// `users`.
    macro_rules! on_the_record {
        () => {
            record().path(label(segment!("users"))).field(
                "email",
                ciphertext().of::<String>().path(label(segment!("email"))),
            )
        };
    }

    /// The field `email`, in a record that states no path. The field states
    /// the whole labelled path.
    macro_rules! on_the_field {
        () => {
            record().field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(label(segment!("users")))
                    .path(label(segment!("email"))),
            )
        };
    }

    /// The reason of a refusal of the input, if `result` is one.
    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    #[tokio::test]
    async fn seals_under_one_context_in_each_form() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let on_the_record = on_the_record!().encrypt(ada(), &keyset).pending().context();
        let on_the_field = on_the_field!().encrypt(ada(), &keyset).pending().context();

        assert_eq!(
            on_the_record, on_the_field,
            "the two forms should seal the field under one context"
        );
    }

    #[tokio::test]
    async fn opens_each_form_as_the_other_on_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let by_the_record = on_the_record!()
            .encrypt(ada(), &keyset)
            .await
            .expect("the record with a path should seal the field");
        let by_the_field = on_the_field!()
            .encrypt(ada(), &keyset)
            .await
            .expect("the record with no path should seal the field");

        let opened_by_the_field: User = on_the_field!()
            .decrypt(by_the_record, &cipher)
            .await
            .expect("the record with no path should open the record with a path");
        let opened_by_the_record: User = on_the_record!()
            .decrypt(by_the_field, &cipher)
            .await
            .expect("the record with a path should open the record with no path");

        assert_eq!(
            opened_by_the_field,
            ada(),
            "the record with no path should open to the sealed value"
        );
        assert_eq!(
            opened_by_the_record,
            ada(),
            "the record with a path should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_the_typed_output_of_a_record_with_a_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let row: UserOutput = on_the_record!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the record with a path should seal the field");

        let refused: Result<User, _> = on_the_field!().decrypt_typed(row, &cipher).await;

        let Err(Error::ContextMismatch { stored }) = &refused else {
            panic!("a record with no path should refuse the path stored around the map, got: {refused:?}");
        };
        assert_eq!(
            stored.as_str(),
            "(users)",
            "the refusal should name the path stored around the map"
        );
        assert_eq!(
            sent.lock().expect("the lock").retrieve.len(),
            0,
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn refuses_the_typed_output_of_a_record_with_no_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let row: UserOutput = on_the_field!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the record with no path should seal the field");

        let refused: Result<User, _> = on_the_record!().decrypt_typed(row, &cipher).await;

        assert_eq!(
            reason(&refused),
            Some(Reason::NoLabelNode),
            "a record with a labelled path should refuse a map with no path around it, got: {refused:?}"
        );
        assert_eq!(
            sent.lock().expect("the lock").retrieve.len(),
            0,
            "no key should be requested"
        );
    }
}
