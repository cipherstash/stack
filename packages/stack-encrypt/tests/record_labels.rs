//! The copies of a label of a record.
//!
//! A partition or a bind on a record is the partition or the bind of every
//! field. When it is a label, each ciphertext field stores a copy of it.
//! A field that is a `sequence()` stores a copy in each element. A field
//! in the clear stores none:
//!
//! | Field of `User` | Declaration | Stored |
//! |---|---|---|
//! | `email` | `ciphertext().path(email)` | `{c, tenant_id}` |
//! | `name` | `ciphertext().path(name)` | `{c, tenant_id}` |
//!
//! To decrypt, the record compares the copies before any key is
//! requested. Two values for one label are refused with
//! `Error::ContextMismatch`. So a field moved from the record of another
//! tenant does not open, if the record has another copy of the label. The
//! caller does not need to call `expect(..)` for that.
//!
//! A record with one ciphertext field has one copy, so a field moved into
//! it is not found. A whole record of another tenant has copies that
//! agree. For a `given` label, only `expect(..)` refuses those two.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{
    segment, CipherText, Decrypt, Descriptor, Encrypt, Error, IntoContext as _, StackCipher,
    StackCipherText,
};
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

#[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    name: String,
}

fn ada() -> User {
    User {
        email: String::from("ada@example.com"),
        name: String::from("Ada"),
    }
}

fn bob() -> User {
    User {
        email: String::from("bob@example.com"),
        name: String::from("Bob"),
    }
}

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// The descriptor of the label `key` with the value `value`, as
/// `Error::ContextMismatch` has it.
fn descriptor_of(key: &'static str, value: u64) -> Descriptor {
    Descriptor::from_piece(&(key, value).into_context())
}

/// `encrypted`, a map of fields, with the field `name` of `other` in the
/// place of its own. Someone who can write the stored rows can do this.
fn with_the_field_of(
    encrypted: StackCipherText,
    other: StackCipherText,
    name: &str,
) -> StackCipherText {
    let (CipherText::Map(mut fields), CipherText::Map(others)) = (encrypted, other) else {
        panic!("a record stores a map");
    };
    let moved = others
        .into_iter()
        .find(|(field, _)| field == name)
        .unwrap_or_else(|| panic!("expected the field `{name}`"));
    fields.retain(|(field, _)| field != name);
    fields.push(moved);
    CipherText::Map(fields)
}

/// The users record. The tenant is a label of the record, and the caller
/// gives it to encrypt. Each field stores a copy of it:
/// `{email: {c, tenant_id}, name: {c, tenant_id}}`.
macro_rules! users {
    () => {
        record()
            .path(segment!("users"))
            .partition(label(given::<TenantId<u64>>()))
            .field("email", ciphertext().path(segment!("email")))
            .field("name", ciphertext().path(segment!("name")))
    };
}

/// The record of `user`, encrypted for `tenant`.
async fn stored(cipher: &Cipher, tenant: u64, user: User) -> StackCipherText {
    users!()
        .encrypt(user, &cipher.default_keyset())
        .with_partition(TenantId(tenant))
        .await
        .expect("the record should be sealed")
}

/// The record of Ada, of tenant 42, with the name of Bob, of tenant 7.
async fn with_a_field_of_another_tenant(cipher: &Cipher) -> StackCipherText {
    let ada = stored(cipher, 42, ada()).await;
    let bob = stored(cipher, 7, bob()).await;
    with_the_field_of(ada, bob, "name")
}

mod given_a_record_with_a_labelled_partition {
    use super::*;

    #[tokio::test]
    async fn opens_a_record_whose_copies_agree() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = stored(&cipher, 42, ada()).await;

        let opened: User = users!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }

    #[tokio::test]
    async fn refuses_a_field_of_another_tenant_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let mixed = with_a_field_of_another_tenant(&cipher).await;

        let opened: Result<User, _> = users!().decrypt(mixed, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the email of tenant 42 and the name of tenant 7 should be refused, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn names_the_copy_that_differs_from_the_first_field() {
        let (cipher, _) = recording_cipher().await;
        let mixed = with_a_field_of_another_tenant(&cipher).await;

        let opened: Result<User, _> = users!().decrypt(mixed, &cipher).await;

        match opened {
            Err(Error::ContextMismatch { stored }) => assert_eq!(
                stored,
                descriptor_of("tenant_id", 7),
                "the error should have the label of the field `name`"
            ),
            other => panic!("expected `Error::ContextMismatch`, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn refuses_a_field_of_another_tenant_that_the_caller_expects_too() {
        let (cipher, sent) = recording_cipher().await;
        let mixed = with_a_field_of_another_tenant(&cipher).await;

        let opened: Result<User, _> = users!()
            .decrypt(mixed, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the fields of two tenants should be refused, also when the caller expects tenant 42, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn opens_a_whole_record_of_another_tenant() {
        // The copies of a whole record agree with each other. So this
        // check does not refuse it. The caller says the tenant with
        // `expect(..)` to refuse it.
        let (cipher, _) = recording_cipher().await;
        let of_tenant_7 = stored(&cipher, 7, bob()).await;

        let opened: User = users!()
            .decrypt(of_tenant_7, &cipher)
            .await
            .expect("a whole record of one tenant should open");

        assert_eq!(
            opened,
            bob(),
            "the record of tenant 7 should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_a_whole_record_of_another_tenant_that_the_caller_does_not_expect() {
        let (cipher, sent) = recording_cipher().await;
        let of_tenant_7 = stored(&cipher, 7, bob()).await;

        let opened: Result<User, _> = users!()
            .decrypt(of_tenant_7, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the record of tenant 7 is not the tenant 42 that the caller expects, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_copy_that_is_not_the_value_of_a_label {
    use stack_encrypt::error::refusal::Reason;
    use stack_encrypt::PassthroughFrame;

    use super::*;

    /// The record of Ada, with bytes under `tenant_id` of the field `name`
    /// that are not the frame of a value.
    async fn with_a_broken_copy(cipher: &Cipher) -> StackCipherText {
        let CipherText::Map(mut fields) = stored(cipher, 42, ada()).await else {
            panic!("a record stores a map");
        };
        for (name, outputs) in &mut fields {
            let (true, CipherText::Map(nodes)) = (name == "name", outputs) else {
                continue;
            };
            for (key, node) in nodes.iter_mut() {
                if key == "tenant_id" {
                    *node = CipherText::Label(PassthroughFrame(vec![0xF0]));
                }
            }
        }
        CipherText::Map(fields)
    }

    /// The copies are compared as values. A copy that is not a value is
    /// not compared: the field that reads it refuses it.
    #[tokio::test]
    async fn is_refused_by_the_field_as_not_a_label() {
        let (cipher, sent) = recording_cipher().await;
        let broken = with_a_broken_copy(&cipher).await;

        let opened: Result<User, _> = users!().decrypt(broken, &cipher).await;

        let reason = match &opened {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        };
        assert_eq!(
            reason,
            Some(Reason::NotLabel),
            "the field should refuse the copy as not a label, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_first_copy_that_is_not_the_value_of_a_label {
    use stack_encrypt::PassthroughFrame;

    use super::*;

    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Contact {
        email: String,
        name: String,
        phone: String,
    }

    fn contact(name: &str) -> Contact {
        Contact {
            email: format!("{name}@example.com"),
            name: String::from(name),
            phone: String::from("+61 2 5550 1234"),
        }
    }

    /// The contacts record: three ciphertext fields, each with a copy of
    /// the tenant.
    macro_rules! contacts {
        () => {
            record()
                .path(segment!("contacts"))
                .partition(label(given::<TenantId<u64>>()))
                .field("email", ciphertext().path(segment!("email")))
                .field("name", ciphertext().path(segment!("name")))
                .field("phone", ciphertext().path(segment!("phone")))
        };
    }

    async fn stored(cipher: &Cipher, tenant: u64, contact: Contact) -> StackCipherText {
        contacts!()
            .encrypt(contact, &cipher.default_keyset())
            .with_partition(TenantId(tenant))
            .await
            .expect("the record should be sealed")
    }

    /// `encrypted` with bytes under `tenant_id` of the field `email` that
    /// are not the frame of a value.
    fn with_a_broken_first_copy(encrypted: StackCipherText) -> StackCipherText {
        let CipherText::Map(mut fields) = encrypted else {
            panic!("a record stores a map");
        };
        for (name, outputs) in &mut fields {
            let (true, CipherText::Map(nodes)) = (name == "email", outputs) else {
                continue;
            };
            for (key, node) in nodes.iter_mut() {
                if key == "tenant_id" {
                    *node = CipherText::Label(PassthroughFrame(vec![0xF0]));
                }
            }
        }
        CipherText::Map(fields)
    }

    /// The copy of `email` is not a value, so it is skipped. The copy of
    /// `name` is then the one that the others must equal. The copy of
    /// `phone`, moved from tenant 7, differs from it.
    #[tokio::test]
    async fn names_the_copy_that_differs_from_the_first_value() {
        let (cipher, sent) = recording_cipher().await;
        let ada = with_a_broken_first_copy(stored(&cipher, 42, contact("ada")).await);
        let bob = stored(&cipher, 7, contact("bob")).await;
        let mixed = with_the_field_of(ada, bob, "phone");

        let opened: Result<Contact, _> = contacts!().decrypt(mixed, &cipher).await;

        match opened {
            Err(Error::ContextMismatch { stored }) => assert_eq!(
                stored,
                descriptor_of("tenant_id", 7),
                "the error should have the copy of the field `phone`"
            ),
            other => panic!("expected `Error::ContextMismatch`, got: {other:?}"),
        }
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_record_with_a_labelled_bind {
    use super::*;

    /// The users record. The ID of the row is a label of the record.
    macro_rules! rows {
        () => {
            record()
                .path(segment!("users"))
                .bind(label(given::<UniqueId<u128>>()))
                .field("email", ciphertext().path(segment!("email")))
                .field("name", ciphertext().path(segment!("name")))
        };
    }

    async fn row(cipher: &Cipher, id: u128, user: User) -> StackCipherText {
        rows!()
            .encrypt(user, &cipher.default_keyset())
            .with_bind(UniqueId(id))
            .await
            .expect("the record should be sealed")
    }

    #[tokio::test]
    async fn refuses_a_field_of_another_row_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let row_1 = row(&cipher, 1, ada()).await;
        let row_2 = row(&cipher, 2, bob()).await;
        let mixed = with_the_field_of(row_1, row_2, "email");

        let opened: Result<User, _> = rows!().decrypt(mixed, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the fields of two rows should be refused, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn opens_a_row_whose_copies_agree() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = row(&cipher, 1, ada()).await;

        let opened: User = rows!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(opened, ada(), "the row should open to the sealed value");
    }
}

mod given_fields_with_labels_of_their_own {
    use super::*;

    /// Each field has a labelled bind of its own, and the two differ. The
    /// record has no bind, so nothing is compared.
    #[tokio::test]
    async fn opens_a_record_whose_fields_have_two_values() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field(
                    "email",
                    ciphertext()
                        .path(segment!("email"))
                        .bind(label(UniqueId(1u64))),
                )
                .field(
                    "name",
                    ciphertext()
                        .path(segment!("name"))
                        .bind(label(UniqueId(2u64))),
                )
        };
        let encrypted = users()
            .encrypt(bob(), &cipher.default_keyset())
            .await
            .expect("the record should be sealed");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(opened, bob(), "the record should open to the sealed value");
    }

    /// The path of a field is a label too. Each field has a path of its
    /// own. So the copies of the path differ, and they are not compared.
    #[tokio::test]
    async fn opens_a_record_whose_path_is_a_label() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(label(segment!("users")))
                .partition(label(given::<TenantId<u64>>()))
                .field("email", ciphertext().path(label(segment!("email"))))
                .field("name", ciphertext().path(label(segment!("name"))))
        };
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(42u64))
            .await
            .expect("the record should be sealed");

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }
}

mod given_one_ciphertext_field {
    use super::*;

    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Account {
        email: String,
        id: u64,
    }

    /// The accounts record: one ciphertext field, and one in the clear.
    macro_rules! accounts {
        () => {
            record()
                .path(segment!("accounts"))
                .partition(label(given::<TenantId<u64>>()))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id")
        };
    }

    fn account() -> Account {
        Account {
            email: String::from("ada@example.com"),
            id: 9,
        }
    }

    async fn encrypted(cipher: &Cipher) -> StackCipherText {
        accounts!()
            .encrypt(account(), &cipher.default_keyset())
            .with_partition(TenantId(42u64))
            .await
            .expect("the record should be sealed")
    }

    #[tokio::test]
    async fn opens_with_one_copy_to_compare() {
        let (cipher, _) = recording_cipher().await;

        let opened: Account = accounts!()
            .decrypt(encrypted(&cipher).await, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            opened,
            account(),
            "the record should open to the sealed value"
        );
    }

    /// A field in the clear has no context, so it reads no label. A node
    /// under `tenant_id` in it is not a copy.
    #[tokio::test]
    async fn does_not_compare_a_node_in_a_field_in_the_clear() {
        let (cipher, _) = recording_cipher().await;
        let CipherText::Map(mut fields) = encrypted(&cipher).await else {
            panic!("a record stores a map");
        };
        let other_tenant = common::passthrough(7u64);
        for (name, outputs) in &mut fields {
            if let (true, CipherText::Map(nodes)) = (name == "id", outputs) {
                nodes.push((
                    String::from("tenant_id"),
                    CipherText::Label(other_tenant.clone()),
                ));
            }
        }

        let opened: Account = accounts!()
            .decrypt(CipherText::Map(fields), &cipher)
            .await
            .expect("a node in a field in the clear should not be compared");

        assert_eq!(
            opened,
            account(),
            "the record should open to the sealed value"
        );
    }
}

mod given_a_field_that_is_a_sequence {
    use super::*;

    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Tagged {
        email: String,
        tags: Vec<String>,
    }

    fn tagged(email: &str, tags: [&str; 2]) -> Tagged {
        Tagged {
            email: String::from(email),
            tags: tags.map(String::from).to_vec(),
        }
    }

    /// The tagged record. Each element of `tags` stores a copy of the
    /// tenant: `{email: {c, tenant_id}, tags: [{c, tenant_id}, ..]}`.
    macro_rules! tagged_users {
        () => {
            record()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .field("email", ciphertext().path(segment!("email")))
                .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
        };
    }

    async fn stored(cipher: &Cipher, tenant: u64, value: Tagged) -> StackCipherText {
        tagged_users!()
            .encrypt(value, &cipher.default_keyset())
            .with_partition(TenantId(tenant))
            .await
            .expect("the record should be sealed")
    }

    /// The elements of the field `tags` of `encrypted`.
    fn tags_of(encrypted: &mut StackCipherText) -> &mut Vec<StackCipherText> {
        let CipherText::Map(fields) = encrypted else {
            panic!("a record stores a map");
        };
        match fields.iter_mut().find(|(name, _)| name == "tags") {
            Some((_, CipherText::Sequence(elements))) => elements,
            other => panic!("expected a sequence of tags, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn opens_a_record_whose_copies_agree() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = stored(&cipher, 42, tagged("ada@example.com", ["admin", "staff"])).await;

        let opened: Tagged = tagged_users!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            opened,
            tagged("ada@example.com", ["admin", "staff"]),
            "the record should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_an_element_of_another_tenant_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let mut ada = stored(&cipher, 42, tagged("ada@example.com", ["admin", "staff"])).await;
        let mut bob = stored(&cipher, 7, tagged("bob@example.com", ["guest", "owner"])).await;
        // The second tag of Ada is the second tag of Bob, with its label.
        let moved = tags_of(&mut bob).remove(1);
        tags_of(&mut ada)[1] = moved;

        let opened: Result<Tagged, _> = tagged_users!().decrypt(ada, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "an element of tenant 7 in a record of tenant 42 should be refused, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_sequence_of_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let ada = stored(&cipher, 42, tagged("ada@example.com", ["admin", "staff"])).await;
        let bob = stored(&cipher, 7, tagged("bob@example.com", ["guest", "owner"])).await;
        let mixed = with_the_field_of(ada, bob, "tags");

        let opened: Result<Tagged, _> = tagged_users!().decrypt(mixed, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the tags of tenant 7 in a record of tenant 42 should be refused, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_batch_of_records {
    use super::*;

    /// A batch of users. Each row has its own copies of the tenant.
    macro_rules! batch {
        () => {
            sequence().each(users!())
        };
    }

    #[tokio::test]
    async fn opens_two_rows_of_two_tenants() {
        // Each row is checked alone. Two rows of two tenants in one batch
        // are not two copies of one label.
        let (cipher, _) = recording_cipher().await;
        let rows = CipherText::Sequence(vec![
            stored(&cipher, 42, ada()).await,
            stored(&cipher, 7, bob()).await,
        ]);

        let opened: Vec<User> = batch!()
            .decrypt(rows, &cipher)
            .await
            .expect("each row should open under its own tenant");

        assert_eq!(
            opened,
            [ada(), bob()],
            "each row should open to its sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_a_row_with_a_field_of_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let rows = CipherText::Sequence(vec![
            stored(&cipher, 42, ada()).await,
            with_a_field_of_another_tenant(&cipher).await,
        ]);

        let opened: Result<Vec<User>, _> = batch!().decrypt(rows, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "a row with the fields of two tenants should be refused, got: {opened:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}
