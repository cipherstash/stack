//! A record that states no path of its own.
//!
//! Each field of the record states its whole path:
//! `record().field("email", ciphertext().path(users).path(email))`. The
//! record can state a partition and a bind before its fields.
//!
//! On the typed route, the record stores an empty path around its map. The
//! value of each field stores its whole path, when the path is a label. A
//! partition or a bind that the record states as a label is stored once,
//! around the map, as for a record with a path.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::output::{
    Encrypted, Entry, Get as _, HCons, HList, HNil, Map, Path, UnderContext,
};
use stack_encrypt::{segment, CipherText, Decrypt, Encrypt, Error, StackCipher, StackCipherText};
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    name: Option<String>,
}

fn ada() -> User {
    User {
        email: "ada@example.com".to_owned(),
        name: Some("Ada".to_owned()),
    }
}

fn grace() -> User {
    User {
        email: "grace@example.com".to_owned(),
        name: None,
    }
}

/// The users record: no path of its own, and a labelled tenant that the
/// caller gives. Each field states its whole path, as a label.
macro_rules! user {
    () => {
        record()
            .partition(label(given::<TenantId<u64>>()))
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(label(segment!("users")))
                    .path(label(segment!("email"))),
            )
            .field(
                "name",
                ciphertext()
                    .of::<Option<String>>()
                    .path(label(segment!("users")))
                    .path(label(segment!("name"))),
            )
    };
}

/// The users record with no path and no label. Each field states its whole
/// path, and no segment is a label.
macro_rules! plain_user {
    () => {
        record()
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(segment!("users"))
                    .path(segment!("email")),
            )
            .field(
                "name",
                ciphertext()
                    .of::<Option<String>>()
                    .path(segment!("users"))
                    .path(segment!("name")),
            )
    };
}

/// One text of a field.
type Text = Encrypted<String>;

/// One text of a field that may be null.
type TextOrNull = Encrypted<Option<String>>;

/// The output of one user: the tenant once, around the map of the two
/// fields. The record states no path, so no segment is around the map.
type UserOutput = UnderContext<HList![TenantId<u64>], Map<HList![Entry<Text>, Entry<TextOrNull>]>>;

/// The output of one user of `plain_user!()`: no segment and no label
/// around the map.
type PlainUserOutput = UnderContext<HNil, Map<HList![Entry<Text>, Entry<TextOrNull>]>>;

/// The reason of a refusal of the input, if `result` is one.
fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// Ada, of tenant 42, by the typed route.
async fn typed(cipher: &Cipher) -> UserOutput {
    user!()
        .encrypt(ada(), &cipher.default_keyset())
        .typed()
        .with_partition(TenantId(42))
        .await
        .expect("the typed call should seal the record")
}

/// The keys of the outputs of the field `field` of a record that the tree
/// route stored.
fn output_keys_of_field(stored: &StackCipherText, field: &str) -> Vec<String> {
    let CipherText::Map(fields) = stored else {
        panic!("a record should store a map");
    };
    let outputs = fields
        .iter()
        .find_map(|(name, outputs)| (name == field).then_some(outputs))
        .unwrap_or_else(|| panic!("the record should store the field `{field}`"));
    let CipherText::Map(outputs) = outputs else {
        panic!("a ciphertext should store a map");
    };
    outputs.iter().map(|(key, _)| key.clone()).collect()
}

/// The bytes of the label `key` that the field `field` of a record stores
/// on the tree route.
fn label_of_field(stored: &StackCipherText, field: &str, key: &str) -> Vec<u8> {
    let CipherText::Map(fields) = stored else {
        panic!("a record should store a map");
    };
    let outputs = fields
        .iter()
        .find_map(|(name, outputs)| (name == field).then_some(outputs))
        .unwrap_or_else(|| panic!("the record should store the field `{field}`"));
    label_of(outputs, key)
}

/// The bytes of the label `key` in the stored outputs of one ciphertext.
fn label_of(outputs: &StackCipherText, key: &str) -> Vec<u8> {
    let CipherText::Map(outputs) = outputs else {
        panic!("a ciphertext should store a map");
    };
    outputs
        .iter()
        .find_map(|(found, node)| match node {
            CipherText::Label(frame) if found == key => Some(frame.0.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("the ciphertext should store the label `{key}`"))
}

/// The bytes of the label of the path that `$declaration`, a ciphertext
/// alone, stores on the tree route.
macro_rules! label_of_path_alone {
    ($cipher:expr, $declaration:expr) => {{
        let stored = $declaration
            .encrypt("ada@example.com".to_owned(), &$cipher.default_keyset())
            .await
            .expect("the ciphertext alone should seal the value");
        label_of(&stored, "path")
    }};
}

mod given_the_tree_route {
    use super::*;

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let stored = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(42))
            .await
            .expect("the record should seal its fields");

        let opened: User = user!()
            .decrypt(stored, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open its fields");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }

    #[tokio::test]
    async fn stores_the_label_of_the_whole_path_and_the_tenant_in_each_field() {
        let (cipher, _) = recording_cipher().await;
        let stored = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(42))
            .await
            .expect("the record should seal its fields");

        assert_eq!(
            output_keys_of_field(&stored, "email"),
            ["c", "path", "tenant_id"],
            "the field should store its sealed value, the label of its path, and the tenant"
        );
        let whole_path = label_of_path_alone!(
            cipher,
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
        );
        let last_segment = label_of_path_alone!(
            cipher,
            ciphertext().of::<String>().path(label(segment!("email")))
        );
        let stored_path = label_of_field(&stored, "email", "path");
        assert_eq!(
            stored_path, whole_path,
            "the field should store the label of the whole path `users/email`"
        );
        assert_ne!(
            stored_path, last_segment,
            "the field should not store the label of `email` alone"
        );
    }

    #[tokio::test]
    async fn opens_a_record_with_no_label() {
        let (cipher, _) = recording_cipher().await;
        let stored = plain_user!()
            .encrypt(grace(), &cipher.default_keyset())
            .await
            .expect("the record should seal its fields");

        let opened: User = plain_user!()
            .decrypt(stored, &cipher)
            .await
            .expect("the record should open its fields");

        assert_eq!(
            opened,
            grace(),
            "the record should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn requests_each_key_under_the_whole_path_of_its_field() {
        let (cipher, sent) = recording_cipher().await;

        plain_user!()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should seal its fields");

        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/email", "users/name"],
            "each key should be requested under the whole path of its field"
        );
    }
}

mod given_the_typed_route {
    use super::*;

    #[tokio::test]
    async fn stores_an_empty_path_and_the_tenant_around_the_map() {
        let (cipher, _) = recording_cipher().await;

        let user = typed(&cipher).await;

        assert!(
            user.path().is_empty(),
            "a record with no path should store no segment around its map"
        );
        let tenant: &TenantId<u64> = user.labels().get();
        assert_eq!(
            tenant,
            &TenantId(42),
            "the tenant should be stored around the map"
        );
    }

    #[tokio::test]
    async fn stores_the_whole_path_on_the_value_of_each_field() {
        let (cipher, _) = recording_cipher().await;

        let (_, _, map) = typed(&cipher).await.into_parts();

        let HCons(email, HCons(name, HNil)) = map.into_entries();
        assert_eq!(
            email.value().path().segments(),
            ["users", "email"],
            "the email should store its whole labelled path"
        );
        assert_eq!(
            name.value().path().segments(),
            ["users", "name"],
            "the name should store its whole labelled path"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let user = typed(&cipher).await;

        let opened: User = user!()
            .decrypt_typed(user, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open its output");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }

    #[tokio::test]
    async fn refuses_another_expected_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let user = typed(&cipher).await;

        let refused: Result<User, _> = user!()
            .decrypt_typed(user, &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "another tenant than expected should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_field_that_stores_another_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (path, labels, map) = typed(&cipher).await.into_parts();
        let HCons(email, rest) = map.into_entries();
        let (key, email) = email.into_parts();
        let (scalar, _, terms, own_labels) = email.into_parts();
        let other = Path::from_texts(["users", "name"]).expect("each text should be a segment");
        let moved = Encrypted::from_parts(scalar, other, terms, own_labels);
        let moved = UnderContext::new(path, labels, Map::new(HCons(Entry::new(key, moved), rest)));

        let refused: Result<User, _> = user!()
            .decrypt_typed(moved, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a field that stores the path of another field should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_path_stored_around_the_map_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (_, labels, map) = typed(&cipher).await.into_parts();
        let around = Path::from_texts(["users"]).expect("each text should be a segment");
        let moved = UnderContext::new(around, labels, map);

        let refused: Result<User, _> = user!()
            .decrypt_typed(moved, &cipher)
            .expect(TenantId(42u64))
            .await;

        let Err(Error::ContextMismatch { stored }) = &refused else {
            panic!("a record with no path should refuse a path around its map, got: {refused:?}");
        };
        assert_eq!(
            stored.as_str(),
            "(users)",
            "the refusal should name the path stored around the map"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn stores_no_path_for_a_record_with_no_label() {
        let (cipher, _) = recording_cipher().await;

        let user: PlainUserOutput = plain_user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        assert!(
            user.path().is_empty(),
            "no segment should be stored around the record"
        );
        let (_, HNil, map) = user.into_parts();
        let HCons(email, _) = map.entries();
        assert!(
            email.value().path().is_empty(),
            "a path that is not a label should not be stored on a field"
        );
        let opened: User = plain_user!()
            .decrypt_typed(UnderContext::new(Path::default(), HNil, map), &cipher)
            .await
            .expect("the declaration should open its output");
        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }

    #[tokio::test]
    async fn opens_every_row_of_a_sequence() {
        let (cipher, _) = recording_cipher().await;
        let users = || sequence().each(user!());
        let rows: Vec<UserOutput> = users()
            .encrypt(vec![ada(), grace()], &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the rows");

        let opened: Vec<User> = users()
            .decrypt_typed(rows, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open its rows");

        assert_eq!(
            opened,
            [ada(), grace()],
            "the rows should open to the sealed values"
        );
    }

    #[tokio::test]
    async fn seals_under_the_contexts_of_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let tree = user!()
            .encrypt(ada(), &keyset)
            .with_partition(TenantId(42))
            .pending()
            .context();
        let typed = user!()
            .encrypt(ada(), &keyset)
            .typed()
            .with_partition(TenantId(42))
            .pending()
            .context();

        assert_eq!(tree, typed, "the two routes should seal under one context");
    }
}

mod given_a_bind_on_a_record_with_no_path {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Email {
        email: String,
    }

    #[tokio::test]
    async fn opens_only_under_the_bind_that_it_was_sealed_under() {
        let (cipher, _) = recording_cipher().await;
        let row = || {
            record().bind(given::<UniqueId<u64>>()).field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(segment!("users"))
                    .path(segment!("email")),
            )
        };
        let ada = Email {
            email: "ada@example.com".to_owned(),
        };
        let sealed = || async {
            row()
                .encrypt(ada.clone(), &cipher.default_keyset())
                .with_bind(UniqueId(9))
                .await
                .expect("the record should seal its field")
        };

        let opened: Email = row()
            .decrypt(sealed().await, &cipher)
            .with_bind(UniqueId(9))
            .await
            .expect("the record should open under its bind");
        let refused: Result<Email, _> = row()
            .decrypt(sealed().await, &cipher)
            .with_bind(UniqueId(10))
            .await;

        assert_eq!(opened, ada, "the record should open to the sealed value");
        assert!(
            matches!(refused, Err(Error::Aead)),
            "the record should not open under another bind, got: {refused:?}"
        );
    }
}

/// A record with no path where one field labels its path and the other
/// does not. The labelled field stores its whole path. The other field
/// stores no path.
mod given_fields_that_label_their_paths_differently {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Contact {
        email: String,
        phone: String,
    }

    fn ada_contact() -> Contact {
        Contact {
            email: "ada@example.com".to_owned(),
            phone: "555 0100".to_owned(),
        }
    }

    /// The contact record: `email` labels its whole path, and `phone` does
    /// not label its path.
    macro_rules! contact {
        () => {
            record()
                .field(
                    "email",
                    ciphertext()
                        .of::<String>()
                        .path(label(segment!("users")))
                        .path(label(segment!("email"))),
                )
                .field(
                    "phone",
                    ciphertext()
                        .of::<String>()
                        .path(segment!("users"))
                        .path(segment!("phone")),
                )
        };
    }

    /// The typed output of one contact: no segment and no label around the
    /// map.
    type ContactOutput = UnderContext<HNil, Map<HList![Entry<Text>, Entry<Text>]>>;

    /// Ada's contact, by the typed route.
    async fn typed_contact(cipher: &Cipher) -> ContactOutput {
        contact!()
            .encrypt(ada_contact(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record")
    }

    /// `stored`, a record that the tree route stored, with the outputs of
    /// its two fields swapped.
    fn with_fields_swapped(stored: StackCipherText) -> StackCipherText {
        let CipherText::Map(fields) = stored else {
            panic!("a record should store a map");
        };
        let (names, outputs): (Vec<_>, Vec<_>) = fields.into_iter().unzip();
        CipherText::Map(names.into_iter().zip(outputs.into_iter().rev()).collect())
    }

    #[tokio::test]
    async fn opens_on_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let stored = contact!()
            .encrypt(ada_contact(), &cipher.default_keyset())
            .await
            .expect("the record should seal its fields");

        let opened: Contact = contact!()
            .decrypt(stored, &cipher)
            .await
            .expect("the record should open its fields");

        assert_eq!(
            opened,
            ada_contact(),
            "the record should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn opens_on_the_typed_route() {
        let (cipher, _) = recording_cipher().await;
        let contact = typed_contact(&cipher).await;

        let opened: Contact = contact!()
            .decrypt_typed(contact, &cipher)
            .await
            .expect("the declaration should open its output");

        assert_eq!(
            opened,
            ada_contact(),
            "the record should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn stores_a_path_on_the_labelled_field_only() {
        let (cipher, _) = recording_cipher().await;

        let contact = typed_contact(&cipher).await;

        assert!(
            contact.path().is_empty(),
            "a record with no path should store no segment around its map"
        );
        let (_, HNil, map) = contact.into_parts();
        let HCons(email, HCons(phone, HNil)) = map.entries();
        assert_eq!(
            email.value().path().segments(),
            ["users", "email"],
            "the email should store its whole labelled path"
        );
        assert!(
            phone.value().path().is_empty(),
            "the phone should store no path, as its path is not a label"
        );
    }

    #[tokio::test]
    async fn refuses_a_swap_of_the_two_fields_on_the_tree_route_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = contact!()
            .encrypt(ada_contact(), &cipher.default_keyset())
            .await
            .expect("the record should seal its fields");

        let refused: Result<Contact, _> = contact!()
            .decrypt(with_fields_swapped(stored), &cipher)
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::NoLabelNode),
            "the email field should refuse the outputs of the phone, which store no path, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_swap_of_the_two_fields_on_the_typed_route_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (path, HNil, map) = typed_contact(&cipher).await.into_parts();
        let HCons(email, HCons(phone, HNil)) = map.into_entries();
        let (email_key, email) = email.into_parts();
        let (phone_key, phone) = phone.into_parts();
        let swapped = Map::new(HCons(
            Entry::new(email_key, phone),
            HCons(Entry::new(phone_key, email), HNil),
        ));

        let refused: Result<Contact, _> = contact!()
            .decrypt_typed(UnderContext::new(path, HNil, swapped), &cipher)
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::NoLabelNode),
            "the email field should refuse the value of the phone, which stores no path, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}
