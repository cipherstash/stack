//! A stored record of EQL types, through the two stored calls.
//!
//! The record `users` has three fields: `email`, a `TextEq`, `age`, an
//! `IntegerOrd`, and `nickname`, a `TextEq` with the segment `alias`. The
//! record states the path `users` and a partition that the caller gives,
//! stored as a label. Each field stores the encrypted form of the
//! plaintext field of the same name.
//!
//! `encrypt_stored` seals a `User` into the record. The EQL value of
//! `email` stores the table `users` and the column `email` in `i`. The
//! value of `age` stores `users` and `age`. The value of `nickname` stores
//! `users` and `alias`, the segment of its `path` attribute. Each stores
//! the tenant in `l`.
//!
//! `decrypt_stored` opens the record back into the `User`.
//!
//! `encrypt_with(EncryptedUser::EMAIL, ..)` seals one email alone, as an
//! UPDATE of one column does. The `TextEq` stores the table `users` and
//! the column `email` in `i`, and the tenant in `l`, as in the whole
//! record. So it opens as the email of the whole record, and the email of
//! the whole record opens alone.

mod common;

use common::cipher;
use eql_bindings::v4::integer::IntegerOrd;
use eql_bindings::v4::text::TextEq;
use eql_bindings::Identifier;
use stack_encrypt::context::TenantId;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, Error};
use zeroize::Zeroize;

/// The plaintext of one user.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    age: i32,
    nickname: String,
}

/// One user as a stored record of `users`, for one tenant.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
struct EncryptedUser {
    email: TextEq,
    age: IntegerOrd,
    #[stash(path = "alias")]
    nickname: TextEq,
}

/// The table and the column that `identifier` names.
fn column(identifier: &Identifier) -> (&str, &str) {
    (&identifier.t, &identifier.c)
}

/// Ada, who is 36, and known as the Countess.
fn ada() -> User {
    User {
        email: "ada@example.com".to_owned(),
        age: 36,
        nickname: "the Countess".to_owned(),
    }
}

mod given_a_stored_record_of_eql_types {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = cipher().await;

        let stored: EncryptedUser = cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the record");

        assert_eq!(
            (column(&stored.email.i), column(&stored.age.i)),
            (("users", "email"), ("users", "age")),
            "each EQL value should store the table and the column of its field"
        );
        assert_eq!(
            column(&stored.nickname.i),
            ("users", "alias"),
            "an EQL value of a field with a `path` attribute should store the attribute as its column"
        );
        let tenant = serde_json::json!({ "tenant_id": 42 });
        assert_eq!(
            (
                serde_json::to_value(&stored.email.l).expect("the labels write as JSON"),
                serde_json::to_value(&stored.age.l).expect("the labels write as JSON")
            ),
            (tenant.clone(), tenant),
            "each EQL value should store the tenant in `l`"
        );

        let user: User = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open");
        assert_eq!(
            user,
            ada(),
            "the record should open to the user that it sealed"
        );
    }

    #[tokio::test]
    async fn refuses_an_eql_value_of_another_table() {
        let (cipher, _) = cipher().await;
        let mut stored: EncryptedUser = cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the record");
        stored.age.i.t = "accounts".to_owned();

        let refused: Result<User, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(42u64)).await;

        let Err(Error::Other(error)) = refused else {
            panic!("an EQL value of another table should be refused, got {refused:?}");
        };
        assert!(
            matches!(
                error.downcast_ref::<TranscodeError>(),
                Some(TranscodeError::PathOutsideRecord { field: "age" })
            ),
            "the refusal should name the field whose table is not the record, got {error:?}"
        );
    }
}

mod given_one_field_alone {
    use super::*;

    #[tokio::test]
    async fn stores_the_table_and_the_column_of_the_field() {
        let (cipher, _) = cipher().await;

        let email: TextEq = cipher
            .default_keyset()
            .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the email alone");
        let nickname: TextEq = cipher
            .default_keyset()
            .encrypt_with(EncryptedUser::NICKNAME, String::from("the Countess"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the nickname alone");

        assert_eq!(
            (column(&email.i), column(&nickname.i)),
            (("users", "email"), ("users", "alias")),
            "each EQL value alone should store the table and the column of its field"
        );
        assert_eq!(
            serde_json::to_value(&email.l).expect("the labels write as JSON"),
            serde_json::json!({ "tenant_id": 42 }),
            "the EQL value alone should store the tenant in `l`"
        );
    }

    #[tokio::test]
    async fn opens_as_the_field_of_the_whole_record() {
        let (cipher, _) = cipher().await;
        let stored: EncryptedUser = cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the record");
        let email: TextEq = cipher
            .default_keyset()
            .encrypt_with(EncryptedUser::EMAIL, String::from("ada@ada.org"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the email alone");

        let alone: String = cipher
            .decrypt_with(EncryptedUser::EMAIL, stored.email.clone())
            .expect(TenantId(42u64))
            .await
            .expect("the email of the whole record should open alone");
        let user: User = cipher
            .decrypt_stored(EncryptedUser { email, ..stored })
            .expect(TenantId(42u64))
            .await
            .expect("the email sealed alone should open in the whole record");

        assert_eq!(
            alone, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(
            user.email, "ada@ada.org",
            "the record should open to the email sealed alone"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, calls) = cipher().await;
        let email: TextEq = cipher
            .default_keyset()
            .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the email alone");

        let refused: Result<String, Error> = cipher
            .decrypt_with(EncryptedUser::EMAIL, email)
            .expect(TenantId(43u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an email of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert!(
            calls.lock().unwrap().retrieve.is_empty(),
            "the refusal should come before any key request"
        );
    }
}
