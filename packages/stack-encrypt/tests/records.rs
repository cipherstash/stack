//! A record: a value with named fields, where each field has a
//! declaration of its own.
//!
//! | Field of `User` | Declaration | Context of the ciphertext |
//! |---|---|---|
//! | `email` | `ciphertext().path(email)` | `((users, email), (tenant_id, t))` |
//! | `id` | In the clear | None |

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts, ExpectsBind};
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, ElementDeclaration, EncryptionDeclaration, Encrypts,
    RecordDeclaration as _,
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
fn users() -> impl EncryptionDeclaration<
    GivenPartitions = (TenantId<u64>, ()),
    GivenBinds = (),
    GivenPaths = (),
> + Encrypts<User>
       + DecryptionDeclaration<DecryptPartitions = (TenantId<u64>, ()), DecryptBinds = ()>
       + Decrypts<User> {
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
    fn users() -> impl EncryptionDeclaration<
        GivenPartitions = (),
        GivenBinds = (UniqueId<u128>, ()),
        GivenPaths = (),
    > + Encrypts<User>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<User>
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

    /// How many key requests `sent` has for decryption.
    fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
        sent.lock().expect("lock").retrieve.len()
    }

    #[tokio::test]
    async fn decrypts_with_no_value_from_the_caller() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt under its label");

        assert_eq!(
            opened.email, "ada@example.com",
            "the field should open under the unique ID that its label has"
        );
        assert_eq!(
            retrieve_calls(&sent),
            1,
            "the record should request its keys in one batch"
        );
    }

    #[tokio::test]
    async fn decrypts_when_the_caller_expects_the_unique_id() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<User, _> = users()
            .decrypt(encrypted, &cipher)
            .expect(UniqueId(9u128))
            .await;

        assert!(opened.is_ok(), "the expected unique ID should be accepted");
        assert_eq!(
            retrieve_calls(&sent),
            1,
            "the record should request its keys in one batch"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_when_the_caller_expects_another_unique_id() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<User, _> = users()
            .decrypt(encrypted, &cipher)
            .expect(UniqueId(10u128))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "a unique ID that the caller does not expect should be refused"
        );
        assert_eq!(
            retrieve_calls(&sent),
            0,
            "the refusal should come before any key is requested"
        );
    }
}

mod given_a_record_of_two_ciphertext_fields {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize)]
    struct Contact {
        email: String,
        phone: String,
    }

    fn contacts(
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Contact>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Contact> {
        record()
            .path(segment!("contacts"))
            .field("email", ciphertext().path(segment!("email")))
            .field("phone", ciphertext().path(segment!("phone")))
    }

    fn ada() -> Contact {
        Contact {
            email: String::from("ada@example.com"),
            phone: String::from("+61 400 000 000"),
        }
    }

    /// `encrypted` with the sealed values of `email` and `phone` swapped.
    fn swapped(encrypted: StackCipherText) -> StackCipherText {
        let CipherText::Map(mut fields) = encrypted else {
            panic!("expected a map of fields");
        };
        let mut sealed = |name: &str| {
            let place = fields
                .iter()
                .position(|(key, _)| key == name)
                .unwrap_or_else(|| panic!("expected the field `{name}`"));
            let CipherText::Map(outputs) = &mut fields[place].1 else {
                panic!("expected the outputs of `{name}`");
            };
            std::mem::replace(&mut outputs[0].1, CipherText::Map(Vec::new()))
        };
        let email = sealed("email");
        let phone = sealed("phone");
        let mut put = |name: &str, node: StackCipherText| {
            if let Some((_, CipherText::Map(outputs))) =
                fields.iter_mut().find(|(key, _)| key == name)
            {
                outputs[0].1 = node;
            }
        };
        put("email", phone);
        put("phone", email);
        CipherText::Map(fields)
    }

    #[tokio::test]
    async fn does_not_decrypt_a_leaf_moved_to_the_place_of_another_field() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = contacts()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        let opened: Result<Contact, _> = contacts().decrypt(swapped(encrypted), &cipher).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a sealed value under the context of another field should not open"
        );
    }

    #[tokio::test]
    async fn decrypts_the_leaves_in_their_own_places() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = contacts()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        let opened: Contact = contacts()
            .decrypt(swapped(swapped(encrypted)), &cipher)
            .await
            .expect("two swaps should put each leaf back in its place");

        assert_eq!(
            (opened.email.as_str(), opened.phone.as_str()),
            ("ada@example.com", "+61 400 000 000"),
            "each field should open to its own value"
        );
    }
}

mod given_a_record_that_cannot_run {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize)]
    struct Pii {
        email: String,
        ssn: String,
    }

    fn pii() -> Pii {
        Pii {
            email: String::from("ada@example.com"),
            ssn: String::from("078-05-1120"),
        }
    }

    /// Two fields of one context, `(users, pii)`.
    fn one_context(
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Pii>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Pii> {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("pii")))
            .field("ssn", ciphertext().path(segment!("pii")))
    }

    /// Two fields of one name.
    fn one_name(
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<std::collections::BTreeMap<&'static str, &'static str>>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Pii> {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("email")
    }

    /// A record of `email` and `ssn`, each under its own path.
    async fn encrypted(cipher: &StackCipher<RecordingSource>) -> StackCipherText {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field("ssn", ciphertext().path(segment!("ssn")))
            .encrypt(pii(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt")
    }

    #[tokio::test]
    async fn refuses_two_fields_of_one_context_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let encrypted = one_context().encrypt(pii(), &cipher.default_keyset()).await;

        assert!(
            matches!(&encrypted, Err(Error::Input(refusal)) if refusal.field() == Some("ssn")),
            "two fields of one context should be refused, got: {:?}",
            encrypted.map(drop)
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_two_fields_of_one_context_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<Pii, _> = one_context().decrypt(encrypted, &cipher).await;

        assert!(
            matches!(&opened, Err(Error::Input(refusal)) if refusal.field() == Some("ssn")),
            "two fields of one context should be refused, got: {:?}",
            opened.as_ref().map(drop)
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn refuses_two_fields_of_one_name_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let encrypted = one_name()
            .encrypt(
                std::collections::BTreeMap::from([("email", "ada@example.com")]),
                &cipher.default_keyset(),
            )
            .await;

        assert!(
            matches!(&encrypted, Err(Error::Input(refusal)) if refusal.field() == Some("email")),
            "two fields of one name should be refused, got: {:?}",
            encrypted.map(drop)
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_two_fields_of_one_name_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = encrypted(&cipher).await;

        let opened: Result<Pii, _> = one_name().decrypt(encrypted, &cipher).await;

        assert!(
            matches!(&opened, Err(Error::Input(refusal)) if refusal.field() == Some("email")),
            "two fields of one name should be refused, got: {:?}",
            opened.as_ref().map(drop)
        );
        assert!(
            sent.lock().expect("lock").retrieved().is_empty(),
            "no key should be requested"
        );
    }
}

/// A database query can select some of the columns of a row. So a stored
/// record can lack a field. The record opens the fields that it has. The
/// type that the caller names decides what a missing field means.
mod given_an_encrypted_record_that_lacks_a_field {
    use std::collections::BTreeMap;

    use recipher_aead::plaintext::Sink as _;
    use recipher_aead::OwnedFrame;
    use stack_encrypt::encrypt::sequence;

    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct Contact {
        email: String,
        phone: String,
    }

    /// The columns that a query selected: `email` alone.
    #[derive(Decrypt, Zeroize, Debug, PartialEq)]
    struct Email {
        email: String,
    }

    /// The columns that a query selected, when it may not select `phone`.
    #[derive(Decrypt, Zeroize, Debug, PartialEq)]
    struct MaybePhone {
        email: String,
        phone: Option<String>,
    }

    /// The record `contacts`, of two ciphertext fields.
    fn contacts(
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Contact>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Contact>
           + Decrypts<Email>
           + Decrypts<MaybePhone>
           + Decrypts<OwnedFrame>
           + ElementDeclaration
           + Clone {
        record()
            .path(segment!("contacts"))
            .field("email", ciphertext().path(segment!("email")))
            .field("phone", ciphertext().path(segment!("phone")))
    }

    fn ada() -> Contact {
        Contact {
            email: String::from("ada@example.com"),
            phone: String::from("+61 400 000 000"),
        }
    }

    /// `encrypted`, a map of fields, with the field `name` removed.
    fn without(encrypted: StackCipherText, name: &str) -> StackCipherText {
        let CipherText::Map(mut fields) = encrypted else {
            panic!("expected a map of fields");
        };
        fields.retain(|(key, _)| key != name);
        CipherText::Map(fields)
    }

    /// The stored record of `ada`, with no `phone`.
    async fn without_phone(cipher: &StackCipher<RecordingSource>) -> StackCipherText {
        let encrypted = contacts()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");
        without(encrypted, "phone")
    }

    /// The record `users`, decrypted into a struct with no `id`.
    fn users_by_email(
    ) -> impl DecryptionDeclaration<DecryptPartitions = (TenantId<u64>, ()), DecryptBinds = ()>
           + Decrypts<Email> {
        record()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    }

    /// The entries of the map in `frame`, each a text.
    fn entries(frame: OwnedFrame) -> BTreeMap<String, String> {
        frame
            .visit(<BTreeMap<String, String> as Decrypt>::sink().checked())
            .expect("the frame should be a map of texts")
    }

    /// How many keys `sent` has for decryption.
    fn keys_retrieved(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
        sent.lock().expect("lock").retrieved().len()
    }

    #[tokio::test]
    async fn decrypts_into_a_struct_of_the_fields_that_it_has_with_one_key() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = without_phone(&cipher).await;

        let opened: Email = contacts()
            .decrypt(encrypted, &cipher)
            .await
            .expect("a record that lacks `phone` should decrypt into a struct with no `phone`");

        assert_eq!(
            opened,
            Email {
                email: String::from("ada@example.com")
            },
            "`email` should open to its value"
        );
        assert_eq!(
            keys_retrieved(&sent),
            1,
            "the record should request a key for `email` only"
        );
    }

    #[tokio::test]
    async fn decrypts_into_a_frame_with_an_entry_for_each_field_that_it_has() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = without_phone(&cipher).await;

        let opened: OwnedFrame = contacts()
            .decrypt(encrypted, &cipher)
            .await
            .expect("a record that lacks `phone` should decrypt into a frame");

        assert_eq!(
            entries(opened),
            BTreeMap::from([(String::from("email"), String::from("ada@example.com"))]),
            "the frame should have `email`, and no entry for `phone`"
        );
        assert_eq!(
            keys_retrieved(&sent),
            1,
            "the record should request a key for `email` only"
        );
    }

    #[tokio::test]
    async fn is_refused_by_a_struct_that_needs_the_field_with_a_shape_mismatch() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = without_phone(&cipher).await;

        let opened: Result<Contact, _> = contacts().decrypt(encrypted, &cipher).await;

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "a struct with a `phone` that is not an `Option` should refuse the record \
             as a shape mismatch, and not as an AEAD error, got: {:?}",
            opened.as_ref().err()
        );
    }

    #[tokio::test]
    async fn decrypts_into_a_struct_whose_option_field_it_lacks_with_none() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = without_phone(&cipher).await;

        let opened: MaybePhone = contacts().decrypt(encrypted, &cipher).await.expect(
            "a record that lacks `phone` should decrypt into a struct whose `phone` is an `Option`",
        );

        assert_eq!(
            opened,
            MaybePhone {
                email: String::from("ada@example.com"),
                phone: None,
            },
            "the missing `phone` should be `None`, and `email` its value"
        );
        assert_eq!(
            keys_retrieved(&sent),
            1,
            "the record should request a key for `email` only"
        );
    }

    #[tokio::test]
    async fn decrypts_the_option_field_to_its_value_when_it_has_the_field() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = contacts()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        let opened: MaybePhone = contacts()
            .decrypt(encrypted, &cipher)
            .await
            .expect("a record with both fields should decrypt into `MaybePhone`");

        assert_eq!(
            opened.phone.as_deref(),
            Some("+61 400 000 000"),
            "`phone` should open to its value"
        );
    }

    #[tokio::test]
    async fn decrypts_a_record_with_no_field_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;

        let opened: OwnedFrame = contacts()
            .decrypt(CipherText::Map(Vec::new()), &cipher)
            .await
            .expect("a record with no field should decrypt");

        assert_eq!(
            entries(opened),
            BTreeMap::new(),
            "the frame should have no entry"
        );
        assert_eq!(keys_retrieved(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn decrypts_a_record_that_lacks_its_passthrough_field() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = users()
            .encrypt(super::ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the record should encrypt");

        let opened: Email = users_by_email()
            .decrypt(without(encrypted, "id"), &cipher)
            .with_partition(TenantId(10))
            .await
            .expect("a record that lacks `id` should decrypt into a struct with no `id`");

        assert_eq!(
            opened.email, "ada@example.com",
            "`email` should open to its value"
        );
        assert_eq!(
            keys_retrieved(&sent),
            1,
            "the record should request a key for `email` only"
        );
    }

    #[tokio::test]
    async fn decrypts_each_row_of_a_batch_with_the_fields_of_that_row() {
        let (cipher, sent) = recording_cipher().await;
        let grace = Contact {
            email: String::from("grace@example.com"),
            phone: String::from("+61 400 000 001"),
        };
        let encrypted = sequence()
            .each(contacts())
            .encrypt(vec![ada(), grace], &cipher.default_keyset())
            .await
            .expect("the batch should encrypt");
        let CipherText::Sequence(mut rows) = encrypted else {
            panic!("expected a sequence of rows");
        };
        let second = rows.pop().expect("the batch should have two rows");
        rows.push(without(second, "phone"));

        let opened: Vec<OwnedFrame> = sequence()
            .each(contacts())
            .decrypt(CipherText::Sequence(rows), &cipher)
            .await
            .expect("a batch with a row that lacks a field should decrypt");

        assert_eq!(
            opened.into_iter().map(entries).collect::<Vec<_>>(),
            [
                BTreeMap::from([
                    (String::from("email"), String::from("ada@example.com")),
                    (String::from("phone"), String::from("+61 400 000 000")),
                ]),
                BTreeMap::from([(String::from("email"), String::from("grace@example.com"))]),
            ],
            "each row should have an entry for each field that it has"
        );
        assert_eq!(
            keys_retrieved(&sent),
            3,
            "the batch should request a key for each field that it has"
        );
    }
}

// A record does not encrypt a value that is not a map: the compiler refuses
// it. `tests/ui/wrong_shape_to_encrypt.rs` has that call.

mod given_fields_that_can_be_a_null {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct Profile {
        email: String,
        phone: Option<String>,
        age: Option<u32>,
        verified: Option<bool>,
    }

    /// A profile with no phone number, no age, and no answer for
    /// `verified`.
    fn no_answers() -> Profile {
        Profile {
            email: String::from("ada@example.com"),
            phone: None,
            age: None,
            verified: None,
        }
    }

    /// A profile with every answer.
    fn answers() -> Profile {
        Profile {
            email: String::from("ada@example.com"),
            phone: Some(String::from("+61 400 000 000")),
            age: Some(36),
            verified: Some(true),
        }
    }

    fn profiles(
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Profile>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Profile> {
        record()
            .path(segment!("profiles"))
            .field("email", ciphertext().path(segment!("email")))
            .field("phone", ciphertext().path(segment!("phone")))
            .field("age", ciphertext().path(segment!("age")))
            .field("verified", ciphertext().path(segment!("verified")))
    }

    /// The names of the fields of an encrypted record, in order.
    fn field_names(encrypted: &StackCipherText) -> Vec<&str> {
        match encrypted {
            CipherText::Map(fields) => fields.iter().map(|(name, _)| name.as_str()).collect(),
            other => panic!("expected a map of fields, got: {other:?}"),
        }
    }

    /// The length of the stored bytes of the sealed value of the field
    /// `name`.
    fn sealed_len(encrypted: &StackCipherText, name: &str) -> usize {
        let CipherText::Map(fields) = encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let Some((_, CipherText::Map(outputs))) = fields.iter().find(|(key, _)| key == name) else {
            panic!("expected the field `{name}` in the encrypted record");
        };
        match outputs.as_slice() {
            [(key, CipherText::Single(sealed))] if key == "c" => sealed.to_bytes().len(),
            other => panic!("expected one sealed value under `c`, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn writes_an_entry_for_every_field() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = profiles()
            .encrypt(no_answers(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        assert_eq!(
            field_names(&encrypted),
            ["email", "phone", "age", "verified"],
            "every null should be sealed, so every field should have an entry"
        );
    }

    #[tokio::test]
    async fn seals_a_null_of_text_as_long_as_an_empty_text() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let with_nulls = profiles()
            .encrypt(no_answers(), &keyset)
            .await
            .expect("the record should encrypt");
        let with_empty_text = profiles()
            .encrypt(
                Profile {
                    phone: Some(String::new()),
                    ..no_answers()
                },
                &keyset,
            )
            .await
            .expect("the record should encrypt");

        assert_eq!(
            sealed_len(&with_nulls, "phone"),
            sealed_len(&with_empty_text, "phone"),
            "the null of text should be sealed as long as an empty text"
        );
    }

    #[tokio::test]
    async fn requests_a_key_for_each_null_as_for_a_value() {
        let (with_nulls, sent_for_nulls) = recording_cipher().await;
        let (with_values, sent_for_values) = recording_cipher().await;

        profiles()
            .encrypt(no_answers(), &with_nulls.default_keyset())
            .await
            .expect("the record should encrypt");
        profiles()
            .encrypt(answers(), &with_values.default_keyset())
            .await
            .expect("the record should encrypt");

        let for_nulls = sent_for_nulls.lock().expect("lock").generated();
        let for_values = sent_for_values.lock().expect("lock").generated();
        assert_eq!(
            for_nulls, for_values,
            "a null should request a key under the descriptor of its field, as a value does"
        );
        assert_eq!(for_nulls.len(), 4, "one key for each field");
    }

    #[tokio::test]
    async fn decrypts_each_null_into_none() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = profiles()
            .encrypt(no_answers(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        let opened: Profile = profiles()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt");

        assert_eq!(
            opened,
            no_answers(),
            "each null should decrypt back into `None`"
        );
    }

    #[tokio::test]
    async fn seals_a_typed_null_as_long_as_a_value() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let with_nulls = profiles()
            .encrypt(no_answers(), &keyset)
            .await
            .expect("the record should encrypt");
        let with_values = profiles()
            .encrypt(answers(), &keyset)
            .await
            .expect("the record should encrypt");

        assert_eq!(
            sealed_len(&with_nulls, "age"),
            sealed_len(&with_values, "age"),
            "the null of a `u32` should be sealed as long as a `u32`"
        );
    }

    #[tokio::test]
    async fn seals_the_null_of_a_bool_as_long_as_a_bool() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let with_nulls = profiles()
            .encrypt(no_answers(), &keyset)
            .await
            .expect("the record should encrypt");
        let with_values = profiles()
            .encrypt(answers(), &keyset)
            .await
            .expect("the record should encrypt");

        assert_eq!(
            sealed_len(&with_nulls, "verified"),
            sealed_len(&with_values, "verified"),
            "the null of a `bool` should be sealed as long as a `bool`"
        );
    }

    #[tokio::test]
    async fn decrypts_every_answer_that_it_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = profiles()
            .encrypt(answers(), &cipher.default_keyset())
            .await
            .expect("the record should encrypt");

        let opened: Profile = profiles()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt");

        assert_eq!(
            opened,
            answers(),
            "each value should decrypt back into itself"
        );
    }
}

mod given_a_field_that_is_a_null {
    use stack_encrypt::{Descriptor, NonEmpty, Protected};
    use vitaminc_protected::Controlled as _;

    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize)]
    struct Profile {
        email: String,
        phone: Option<String>,
    }

    #[derive(Encrypt, Decrypt, Zeroize)]
    struct ProtectedProfile {
        email: String,
        phone: Protected<Option<String>>,
    }

    /// A record whose field `phone` has a unique ID of `len` characters.
    fn profiles(
        len: usize,
    ) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Profile> {
        let unique = NonEmpty::new("u".repeat(len)).expect("the unique ID is not empty");
        record()
            .path(segment!("profiles"))
            .field("email", ciphertext().path(segment!("email")))
            .field(
                "phone",
                ciphertext().path(segment!("phone")).bind(UniqueId(unique)),
            )
    }

    #[tokio::test]
    async fn refuses_the_context_of_the_field_as_it_does_for_a_value() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let profile = |phone| Profile {
            email: String::from("ada@example.com"),
            phone,
        };

        let with_a_value = profiles(Descriptor::MAX_LEN)
            .encrypt(profile(Some(String::from("+61 400 000 000"))), &keyset)
            .await
            .err();
        let with_a_null = profiles(Descriptor::MAX_LEN)
            .encrypt(profile(None), &keyset)
            .await
            .err();

        assert!(
            matches!(with_a_value, Some(Error::DescriptorTooLong { .. })),
            "expected `Error::DescriptorTooLong` for a value, got: {with_a_value:?}"
        );
        assert!(
            matches!(with_a_null, Some(Error::DescriptorTooLong { .. })),
            "a null should be refused for the context of its field too, got: {with_a_null:?}"
        );
        assert!(
            sent.lock().expect("lock").generated().is_empty(),
            "no key should be requested for a record that is refused"
        );
    }

    #[tokio::test]
    async fn decrypts_a_protected_null_into_a_protected_none() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || {
            record()
                .path(segment!("profiles"))
                .field("email", ciphertext().path(segment!("email")))
                .field("phone", ciphertext().path(segment!("phone")))
        };
        let encrypted = declaration()
            .encrypt(
                ProtectedProfile {
                    email: String::from("ada@example.com"),
                    phone: Protected::new(None),
                },
                &cipher.default_keyset(),
            )
            .await
            .expect("the record should encrypt");

        let opened = declaration()
            .decrypt::<ProtectedProfile, _>(encrypted, &cipher)
            .await
            .map(|opened| opened.phone.risky_ref().is_none());

        assert!(
            matches!(opened, Ok(true)),
            "a protected null should decrypt back into a protected `None`, got: {opened:?}"
        );
    }
}
