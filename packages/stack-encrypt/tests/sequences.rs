//! Tests of `sequence()`: one call that encrypts many values, such as
//! many rows of a table. One declaration encrypts every element.
//!
//! | Declaration | The value | The encrypted value |
//! |---|---|---|
//! | `sequence().each(ciphertext()..)` | A `Vec` of scalars | A sequence. Each element is a map with the sealed scalar under `c` |
//! | `sequence().each(record()..)` | A `Vec` of structs | A sequence of maps: one encrypted record for each struct |
//! | A record with a sequence as a field | A struct with a `Vec` in it | A map. The field is a sequence |
//! | `sequence().each(ciphertext()..)` | An iterator in a `Seq` | The sequence that a `Vec` of the same items gives |
//!
//! `tests/ui/sequence_misuse.rs` has the calls that do not compile.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, SentDescriptors};
use recipher_frame::{decode_ciphertext_with, encode_ciphertext};
use stack_encrypt::context::{given, label, TenantId};
use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts, ExpectsPartition};
use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, ElementDeclaration, EncryptionDeclaration,
    Encrypts, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{Reason, Step};
use stack_encrypt::{
    segment, CipherText, Decrypt, Encrypt, Error, Protected, SealedValue, Seq, StackCipherText,
};
use zeroize::Zeroize;

/// The tags that the tests seal.
fn tags() -> Vec<String> {
    vec![String::from("admin"), String::from("staff")]
}

/// A sequence of tags. The context of each tag is `(users, tags)`.
fn tags_of_a_user(
) -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
       + Encrypts<Vec<String>>
       + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
       + Decrypts<Vec<String>> {
    sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")))
}

/// The elements of an encrypted sequence.
fn elements_of(encrypted: StackCipherText) -> Vec<StackCipherText> {
    match encrypted {
        CipherText::Sequence(elements) => elements,
        other => panic!("expected a sequence, got: {other:?}"),
    }
}

/// The one output of a declaration, under `key`.
fn output_of(outputs: StackCipherText, key: &str) -> StackCipherText {
    match outputs {
        CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == key => {
            entries.remove(0).1
        }
        other => panic!("expected one output under `{key}`, got: {other:?}"),
    }
}

/// What the declaration of the field `name` wrote, in an encrypted record.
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

/// How many key requests of each kind were sent: to generate, and to
/// retrieve.
fn requests(sent: &Arc<Mutex<SentDescriptors>>) -> (usize, usize) {
    let sent = sent.lock().expect("the lock of the recorded requests");
    (sent.generate.len(), sent.retrieve.len())
}

/// Why the call refused the caller's input, if it did.
fn reason_of<T>(result: &Result<T, Error>) -> Option<Reason> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The row and the field that the error names, when the call refused the
/// caller's input.
fn row_and_field_of<T>(result: &Result<T, Error>) -> (Option<usize>, Option<String>) {
    match result {
        Err(Error::Input(refusal)) => (refusal.row(), refusal.field().map(str::to_owned)),
        _ => (None, None),
    }
}

mod given_a_sequence_of_scalars {
    use super::*;

    #[tokio::test]
    async fn decrypts_into_the_sequence_that_it_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt");

        assert_eq!(opened, tags(), "the elements should come back in order");
    }

    #[tokio::test]
    async fn encrypts_a_sequence_by_reference() {
        let (cipher, _) = recording_cipher().await;
        let kept = tags();
        let encrypted = sequence()
            .each(ciphertext().path(segment!("users")).path(segment!("tags")))
            .encrypt(&kept, &cipher.default_keyset())
            .await
            .expect("a sequence by reference should encrypt");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt");

        assert_eq!(opened, kept);
    }

    #[tokio::test]
    async fn encrypts_a_protected_sequence_as_it_encrypts_the_sequence() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(ciphertext().path(segment!("users")).path(segment!("tags")))
            .encrypt(Protected::new(tags()), &cipher.default_keyset())
            .await
            .expect("a protected sequence should encrypt");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt");

        assert_eq!(
            opened,
            tags(),
            "a protected sequence should decrypt as the sequence inside it"
        );
    }

    #[tokio::test]
    async fn gives_a_sequence_with_the_outputs_of_each_element() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");

        let sealed: Vec<bool> = elements_of(encrypted)
            .into_iter()
            .map(|element| matches!(output_of(element, "c"), CipherText::Single(_)))
            .collect();

        assert_eq!(
            sealed,
            [true, true],
            "each element should be a map with one sealed value under `c`"
        );
    }

    #[tokio::test]
    async fn seals_each_element_under_the_context_of_the_declaration_inside() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");

        let mut opened = Vec::new();
        for element in elements_of(encrypted) {
            let tag: Result<String, _> = cipher
                .decrypt(output_of(element, "c"), ("users", "tags"))
                .await;
            opened.push(tag.expect("`(users, tags)` should open each element"));
        }

        assert_eq!(
            opened,
            tags(),
            "the context of each element should be `(users, tags)`, with nothing from the sequence"
        );
    }

    #[tokio::test]
    async fn opens_one_element_alone_with_the_declaration_inside() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");
        let second = elements_of(encrypted).remove(1);

        let opened: String = ciphertext()
            .path(segment!("users"))
            .path(segment!("tags"))
            .decrypt(second, &cipher)
            .await
            .expect("the declaration inside should open one element");

        assert_eq!(opened, "staff");
    }

    #[tokio::test]
    async fn makes_one_key_request_to_encrypt_every_element() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await;

        assert!(encrypted.is_ok(), "the sequence should encrypt");
        assert_eq!(
            requests(&sent),
            (1, 0),
            "two elements should be one request to generate keys"
        );
    }

    #[tokio::test]
    async fn makes_one_key_request_to_decrypt_every_element() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");

        let opened: Result<Vec<String>, _> = tags_of_a_user().decrypt(encrypted, &cipher).await;

        assert!(opened.is_ok(), "the sequence should decrypt");
        assert_eq!(
            requests(&sent),
            (1, 1),
            "two elements should be one request to retrieve keys"
        );
    }

    #[tokio::test]
    async fn refuses_an_element_that_is_not_a_scalar() {
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(ciphertext().path(segment!("users")).path(segment!("tags")))
            .encrypt(vec![vec!["admin"], vec!["staff"]], &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAScalar),
            "a sequence is not one scalar, got: {refused:?}"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }

    #[tokio::test]
    async fn names_the_row_of_an_element_that_is_not_a_scalar() {
        let (cipher, _) = recording_cipher().await;
        // A ciphertext takes the null in row 0. A ciphertext does not take
        // the sequence in row 1.
        let values = vec![None, Some(vec!["admin"])];

        let refused = sequence()
            .each(ciphertext().path(segment!("users")).path(segment!("tags")))
            .encrypt(values, &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAScalar),
            "a list is not one scalar, got: {refused:?}"
        );
        assert_eq!(
            row_and_field_of(&refused),
            (Some(1), None),
            "the error should name the second row, and no field"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_into_a_sequence_of_another_type() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the sequence should encrypt");

        let opened: Result<Vec<u64>, _> = sequence()
            .each(ciphertext().path(segment!("users")).path(segment!("tags")))
            .decrypt(encrypted, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "text should not open as a number, got: {opened:?}"
        );
    }
}

mod given_a_sequence_with_no_element {
    use super::*;

    #[tokio::test]
    async fn encrypts_to_a_sequence_with_no_element() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .await
            .expect("an empty sequence should encrypt");

        assert!(
            elements_of(encrypted).is_empty(),
            "an empty sequence should have no element"
        );
    }

    #[tokio::test]
    async fn decrypts_into_a_sequence_with_no_element() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .await
            .expect("an empty sequence should encrypt");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(encrypted, &cipher)
            .await
            .expect("an empty sequence should decrypt");

        assert!(opened.is_empty(), "no element should come back");
    }

    #[tokio::test]
    async fn makes_no_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .await
            .expect("an empty sequence should encrypt");

        let opened: Result<Vec<String>, _> = tags_of_a_user().decrypt(encrypted, &cipher).await;

        assert!(opened.is_ok(), "an empty sequence should decrypt");
        assert_eq!(
            requests(&sent),
            (0, 0),
            "a sequence with no element has no key to ask for"
        );
    }

    #[tokio::test]
    async fn decrypts_after_the_transport_codec_wrote_it_and_read_it() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_user()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .await
            .expect("an empty sequence should encrypt");
        let mut bytes = Vec::new();
        encode_ciphertext(&encrypted, &mut bytes).expect("the codec should write the sequence");
        let read = decode_ciphertext_with(&bytes, SealedValue::from_bytes)
            .expect("the codec should read the sequence");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(read, &cipher)
            .await
            .expect("the sequence that was read should decrypt");

        assert!(opened.is_empty(), "no element should come back");
    }
}

mod given_an_iterator_in_a_seq {
    use super::*;
    use stack_encrypt::context::PathSegment;
    use stack_encrypt::encrypt::{Ciphertext, Each, Path};

    /// The tags as an iterator: each tag of `tags()`, drawn one at a time.
    fn tags_one_at_a_time() -> Seq<impl Iterator<Item = String>> {
        Seq(tags().into_iter().map(|tag| tag.trim().to_owned()))
    }

    /// The declaration of `tags_of_a_user()`, as its own type. So it
    /// encrypts a value of any type that is a sequence.
    fn tags_of_each_item() -> Each<Path<Path<Ciphertext, PathSegment>, PathSegment>> {
        sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")))
    }

    /// The form of an encrypted value: its nodes, with no byte of a leaf.
    fn form_of(encrypted: &StackCipherText) -> String {
        match encrypted {
            CipherText::Single(_) => String::from("sealed"),
            CipherText::Sequence(elements) => {
                let elements: Vec<String> = elements.iter().map(form_of).collect();
                format!("[{}]", elements.join(", "))
            }
            CipherText::Map(entries) => {
                let entries: Vec<String> = entries
                    .iter()
                    .map(|(key, value)| format!("{key}: {}", form_of(value)))
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
            other => panic!("expected a sealed value, a sequence or a map, got: {other:?}"),
        }
    }

    /// How many bytes the transport codec writes for `encrypted`.
    fn encoded_len(encrypted: &StackCipherText) -> usize {
        let mut bytes = Vec::new();
        encode_ciphertext(encrypted, &mut bytes).expect("the codec should write the value");
        bytes.len()
    }

    #[tokio::test]
    async fn gives_the_form_that_a_vec_of_the_same_items_gives() {
        let (cipher, _) = recording_cipher().await;
        let from_the_iterator = tags_of_each_item()
            .encrypt(tags_one_at_a_time(), &cipher.default_keyset())
            .await
            .expect("the iterator should encrypt");
        let from_the_vec = tags_of_a_user()
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("the `Vec` should encrypt");

        assert_eq!(
            form_of(&from_the_iterator),
            form_of(&from_the_vec),
            "the encrypted value should have the nodes that a `Vec` gives"
        );
        assert_eq!(
            encoded_len(&from_the_iterator),
            encoded_len(&from_the_vec),
            "the encrypted value should be as long as the one that a `Vec` gives"
        );
    }

    #[tokio::test]
    async fn opens_with_a_declaration_of_a_vec_as_the_vec_of_its_items() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_each_item()
            .encrypt(tags_one_at_a_time(), &cipher.default_keyset())
            .await
            .expect("the iterator should encrypt");

        let opened: Vec<String> = tags_of_a_user()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration of a `Vec` should open it");

        assert_eq!(opened, tags(), "the items should come back in order");
    }

    #[tokio::test]
    async fn makes_one_key_request_to_encrypt_every_item() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = tags_of_each_item()
            .encrypt(tags_one_at_a_time(), &cipher.default_keyset())
            .await;

        assert!(encrypted.is_ok(), "the iterator should encrypt");
        assert_eq!(
            requests(&sent),
            (1, 0),
            "two items should be one request to generate keys"
        );
    }

    #[tokio::test]
    async fn encrypts_an_iterator_with_no_item_to_a_sequence_with_no_element() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_each_item()
            .encrypt(Seq(std::iter::empty::<String>()), &cipher.default_keyset())
            .await
            .expect("an iterator with no item should encrypt");

        assert!(
            elements_of(encrypted).is_empty(),
            "an iterator with no item should give no element"
        );
    }

    #[tokio::test]
    async fn names_the_row_of_an_item_that_is_not_a_scalar() {
        let (cipher, _) = recording_cipher().await;
        // A ciphertext takes the null in row 0. A ciphertext does not take
        // the sequence in row 1.
        let items = [None, Some(vec!["admin"])].into_iter();

        let refused = tags_of_each_item()
            .encrypt(Seq(items), &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAScalar),
            "a list is not one scalar, got: {refused:?}"
        );
        assert_eq!(
            row_and_field_of(&refused),
            (Some(1), None),
            "the error should name the second row, and no field"
        );
    }
}

mod given_a_batch_of_records {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct User {
        email: String,
        id: u64,
    }

    fn users() -> Vec<User> {
        vec![
            User {
                email: String::from("ada@example.com"),
                id: 7,
            },
            User {
                email: String::from("grace@example.com"),
                id: 8,
            },
        ]
    }

    /// One row: the record `users`, for the tenant of each call.
    fn row() -> impl EncryptionDeclaration<
        GivenPartitions = (TenantId<u64>, ()),
        GivenBinds = (),
        GivenPaths = (),
    > + Encrypts<User>
           + DecryptionDeclaration<DecryptPartitions = (TenantId<u64>, ()), DecryptBinds = ()>
           + Decrypts<User>
           + ElementDeclaration
           + Clone {
        record()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    }

    #[tokio::test]
    async fn decrypts_into_the_structs_that_it_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");

        let opened: Vec<User> = sequence()
            .each(row())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .await
            .expect("the batch should decrypt");

        assert_eq!(opened, users(), "the rows should come back in order");
    }

    #[tokio::test]
    async fn gives_a_sequence_of_maps() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");

        let fields: Vec<Vec<String>> = elements_of(encrypted)
            .into_iter()
            .map(|row| match row {
                CipherText::Map(fields) => fields.into_iter().map(|(name, _)| name).collect(),
                other => panic!("expected a map of fields, got: {other:?}"),
            })
            .collect();

        assert_eq!(
            fields,
            [["email", "id"], ["email", "id"]],
            "each row should be the map of its fields"
        );
    }

    #[tokio::test]
    async fn opens_one_row_alone_with_the_record() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");
        let second = elements_of(encrypted).remove(1);

        let opened: User = row()
            .decrypt(second, &cipher)
            .with_partition(TenantId(10))
            .await
            .expect("the record should open one row");

        assert_eq!(opened.email, "grace@example.com");
    }

    #[tokio::test]
    async fn seals_every_row_under_the_tenant_that_the_caller_gives_once() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");

        let mut opened = Vec::new();
        for row in elements_of(encrypted) {
            let email: Result<String, _> = cipher
                .decrypt(
                    output_of(field_of(row, "email"), "c"),
                    (("users", "email"), ("tenant_id", 10u64)),
                )
                .await;
            opened.push(email.expect("the tenant 10 should open the field of each row"));
        }

        assert_eq!(opened, ["ada@example.com", "grace@example.com"]);
    }

    #[tokio::test]
    async fn does_not_decrypt_for_another_tenant() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");

        let opened: Result<Vec<User>, _> = sequence()
            .each(row())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(11))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a batch of the tenant 10 should not open for the tenant 11"
        );
    }

    #[tokio::test]
    async fn makes_one_key_request_for_the_whole_batch() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = sequence()
            .each(row())
            .encrypt(users(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the batch should encrypt");

        let opened: Result<Vec<User>, _> = sequence()
            .each(row())
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(10))
            .await;

        assert!(opened.is_ok(), "the batch should decrypt");
        assert_eq!(
            requests(&sent),
            (1, 1),
            "two rows should be one request to generate keys, and one to retrieve them"
        );
    }

    #[tokio::test]
    async fn refuses_a_row_that_is_not_a_map() {
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(row())
            .encrypt(vec![1u64, 2], &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAnObject),
            "a number is not a record, got: {refused:?}"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }
}

mod given_a_batch_with_a_row_that_is_refused {
    use std::collections::BTreeMap;

    use super::*;

    /// One row: the record `users`, with the fields `email` and `id`.
    fn row() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<BTreeMap<&'static str, &'static str>>
           + ElementDeclaration
           + Clone {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    }

    fn ada() -> BTreeMap<&'static str, &'static str> {
        BTreeMap::from([("email", "ada@example.com"), ("id", "7")])
    }

    #[tokio::test]
    async fn names_the_row_and_the_field_that_the_row_lacks() {
        let (cipher, sent) = recording_cipher().await;
        let rows = vec![ada(), BTreeMap::from([("id", "8")])];

        let refused = sequence()
            .each(row())
            .encrypt(rows, &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::FieldMissing),
            "the second row has no email, got: {refused:?}"
        );
        assert_eq!(
            row_and_field_of(&refused),
            (Some(1), Some(String::from("email"))),
            "the error should name the second row and its missing field"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }

    #[tokio::test]
    async fn names_the_row_that_is_not_a_map() {
        let (cipher, _) = recording_cipher().await;
        let rows = vec![Some(ada()), Some(ada()), None];

        let refused = sequence()
            .each(row())
            .encrypt(rows, &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAnObject),
            "a null is not a record, got: {refused:?}"
        );
        assert_eq!(
            row_and_field_of(&refused),
            (Some(2), None),
            "the error should name the third row, and no field"
        );
    }

    #[tokio::test]
    async fn names_no_row_for_one_record() {
        let (cipher, _) = recording_cipher().await;

        let refused = row()
            .encrypt(BTreeMap::from([("id", "8")]), &cipher.default_keyset())
            .await;

        assert_eq!(
            row_and_field_of(&refused),
            (None, Some(String::from("email"))),
            "one record is not a batch, so its error names no row"
        );
    }
}

mod given_a_record_with_a_sequence_as_a_field {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct User {
        email: String,
        tags: Vec<String>,
    }

    fn ada() -> User {
        User {
            email: String::from("ada@example.com"),
            tags: tags(),
        }
    }

    /// The record `users`, for the tenant of each call. The field `tags`
    /// is a sequence.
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
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
    }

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

        assert_eq!(opened, ada());
    }

    #[tokio::test]
    async fn seals_each_element_under_the_record_then_the_field_then_the_tenant() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the record should encrypt");

        let mut opened = Vec::new();
        for element in elements_of(field_of(encrypted, "tags")) {
            let tag: Result<String, _> = cipher
                .decrypt(
                    output_of(element, "c"),
                    (("users", "tags"), ("tenant_id", 10u64)),
                )
                .await;
            opened.push(tag.expect("the three components in order should open each element"));
        }

        assert_eq!(
            opened,
            tags(),
            "the context of each element should be `((users, tags), (tenant_id, 10))`"
        );
    }

    #[tokio::test]
    async fn makes_one_key_request_for_the_record() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = users()
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await;

        assert!(encrypted.is_ok(), "the record should encrypt");
        assert_eq!(
            requests(&sent),
            (1, 0),
            "one scalar and two elements should be one request"
        );
    }

    #[tokio::test]
    async fn refuses_a_value_of_the_field_that_is_not_a_sequence() {
        #[derive(Encrypt)]
        struct OneTag {
            email: String,
            tags: String,
        }
        let (cipher, sent) = recording_cipher().await;
        let one_tag = OneTag {
            email: String::from("ada@example.com"),
            tags: String::from("admin"),
        };

        let refused = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
            .encrypt(one_tag, &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAnArray),
            "text is not a sequence, got: {refused:?}"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }

    #[tokio::test]
    async fn refuses_two_sequences_of_one_context() {
        #[derive(Encrypt)]
        struct Lists {
            tags: Vec<String>,
            roles: Vec<String>,
        }
        let (cipher, sent) = recording_cipher().await;
        let lists = Lists {
            tags: tags(),
            roles: tags(),
        };

        // Both fields seal each element under `(users, lists)`. So an
        // element of one field would open in the place of an element of the
        // other field.
        let refused = record()
            .path(segment!("users"))
            .field(
                "tags",
                sequence().each(ciphertext().path(segment!("lists"))),
            )
            .field(
                "roles",
                sequence().each(ciphertext().path(segment!("lists"))),
            )
            .encrypt(lists, &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::SharedIdentity),
            "two sequences of one context should be refused, got: {refused:?}"
        );
        assert!(
            matches!(&refused, Err(Error::Input(refusal)) if refusal.field() == Some("roles")),
            "the refusal should name the second field, got: {refused:?}"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }

    #[tokio::test]
    async fn refuses_a_sequence_and_a_ciphertext_of_one_context() {
        let (cipher, sent) = recording_cipher().await;

        // The ciphertext and each element of the sequence are sealed under
        // `(users, email)`.
        let refused = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field(
                "tags",
                sequence().each(ciphertext().path(segment!("email"))),
            )
            .encrypt(ada(), &cipher.default_keyset())
            .await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::SharedIdentity),
            "a sequence with the context of another field should be refused, got: {refused:?}"
        );
        assert!(
            matches!(&refused, Err(Error::Input(refusal)) if refusal.field() == Some("tags")),
            "the refusal should name the second field, got: {refused:?}"
        );
        assert_eq!(requests(&sent), (0, 0), "a refused call asks for no key");
    }
}

mod given_a_refusal_in_a_record_with_a_sequence_as_a_field {
    use super::*;

    /// Why a record refuses `value`, and the field that the error names.
    /// The field `tags` of the record is a sequence of ciphertexts.
    async fn refusal_of(value: impl recipher_aead::EncryptMap) -> (Option<Reason>, Option<String>) {
        let (reason, field, _) = placed_refusal_of(value).await;
        (reason, field)
    }

    /// Why a record refuses `value`, the field that the error names, and
    /// the steps of its place. The record is the one of [`refusal_of`].
    async fn placed_refusal_of(
        value: impl recipher_aead::EncryptMap,
    ) -> (Option<Reason>, Option<String>, Vec<Step>) {
        let (cipher, _) = recording_cipher().await;
        let refused = record()
            .path(segment!("users"))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
            .encrypt(value, &cipher.default_keyset())
            .await;
        match &refused {
            Err(Error::Input(refusal)) => (
                refusal.reason(),
                refusal.field().map(str::to_owned),
                refusal
                    .place()
                    .map(|place| place.steps().to_vec())
                    .unwrap_or_default(),
            ),
            _ => (None, None, Vec::new()),
        }
    }

    #[tokio::test]
    async fn names_the_field_whose_value_is_a_scalar() {
        let tags = std::collections::BTreeMap::from([("tags", "admin")]);

        assert_eq!(
            refusal_of(tags).await,
            (Some(Reason::NotAnArray), Some(String::from("tags"))),
            "text is not a sequence, and the refusal should name the field"
        );
    }

    #[tokio::test]
    async fn names_the_field_and_the_element_that_is_not_a_scalar() {
        let tags = std::collections::BTreeMap::from([("tags", vec![vec!["admin"]])]);

        assert_eq!(
            placed_refusal_of(tags).await,
            (
                Some(Reason::NotAScalar),
                Some(String::from("tags")),
                vec![Step::Key(String::from("tags")), Step::Index(0)]
            ),
            "the refusal of an element should name the field and the element"
        );
    }

    /// The message and the payload of the refusal of `refused`.
    fn message_and_payload<T>(refused: &Result<T, Error>) -> Option<(String, serde_json::Value)> {
        match refused {
            Err(Error::Input(refusal)) => Some((
                refusal.to_string(),
                serde_json::Value::Object(stack_encrypt::ErrorPayload::payload(refusal.as_ref())),
            )),
            _ => None,
        }
    }

    #[tokio::test]
    async fn names_the_place_in_the_message_and_the_payload() {
        let (cipher, _) = recording_cipher().await;
        let tags = std::collections::BTreeMap::from([("tags", vec![vec!["admin"]])]);

        let refused = record()
            .path(segment!("users"))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
            .encrypt(tags, &cipher.default_keyset())
            .await;

        assert_eq!(
            message_and_payload(&refused),
            Some((
                String::from(
                    "the record to encrypt does not match the plan: the value is not a scalar, \
                     and one ciphertext contains one scalar (field \"tags\"[0])"
                ),
                serde_json::json!({ "field": "tags", "place": ["tags", 0], "reason": "not_a_scalar" })
            )),
            "the message and the payload should name the field and the element"
        );
    }

    #[tokio::test]
    async fn names_the_row_and_the_place_in_a_batch() {
        let (cipher, _) = recording_cipher().await;
        let users = vec![
            std::collections::BTreeMap::from([("tags", Vec::<Vec<&str>>::new())]),
            std::collections::BTreeMap::from([("tags", vec![vec!["admin"]])]),
        ];

        let refused = sequence()
            .each(
                record()
                    .path(segment!("users"))
                    .field("tags", sequence().each(ciphertext().path(segment!("tags")))),
            )
            .encrypt(users, &cipher.default_keyset())
            .await;

        assert_eq!(
            message_and_payload(&refused),
            Some((
                String::from(
                    "the record to encrypt does not match the plan: the value is not a scalar, \
                     and one ciphertext contains one scalar (row 1, field \"tags\"[0])"
                ),
                serde_json::json!({
                    "field": "tags",
                    "place": ["tags", 0],
                    "reason": "not_a_scalar",
                    "row": 1
                })
            )),
            "the message and the payload should name the row, the field, and the element"
        );
    }
}

mod given_a_sequence_of_sequences {
    use super::*;

    #[tokio::test]
    async fn decrypts_into_the_sequences_that_it_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let scores = || sequence().each(sequence().each(ciphertext().path(segment!("scores"))));
        let rows = vec![vec![1u64, 2], Vec::new(), vec![3]];
        let encrypted = scores()
            .encrypt(rows.clone(), &cipher.default_keyset())
            .await
            .expect("the sequences should encrypt");

        let opened: Vec<Vec<u64>> = scores()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequences should decrypt");

        assert_eq!(opened, rows);
    }
}

mod given_a_labelled_tenant {
    use super::*;

    /// A sequence of tags. The caller gives the tenant when the call
    /// encrypts. Each element has the tenant as a label.
    fn tags_of_a_tenant() -> impl EncryptionDeclaration<
        GivenPartitions = (TenantId<u64>, ()),
        GivenBinds = (),
        GivenPaths = (),
    > + Encrypts<Vec<String>>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<Vec<String>>
           + ExpectsPartition<TenantId<u64>> {
        sequence().each(
            ciphertext()
                .path(segment!("tags"))
                .partition(label(given::<TenantId<u64>>())),
        )
    }

    #[tokio::test]
    async fn decrypts_with_the_tenant_that_each_element_has() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = tags_of_a_tenant()
            .encrypt(tags(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the sequence should encrypt");

        let opened: Vec<String> = tags_of_a_tenant()
            .decrypt(encrypted, &cipher)
            .await
            .expect("each element should give its tenant");

        assert_eq!(opened, tags());
    }

    #[tokio::test]
    async fn refuses_a_tenant_that_the_caller_does_not_expect() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = tags_of_a_tenant()
            .encrypt(tags(), &cipher.default_keyset())
            .with_partition(TenantId(10))
            .await
            .expect("the sequence should encrypt");

        let opened: Result<Vec<String>, _> = tags_of_a_tenant()
            .decrypt(encrypted, &cipher)
            .expect(TenantId(11u64))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the tenant 10 is not the tenant 11 that the caller expects, got: {opened:?}"
        );
        assert_eq!(
            requests(&sent).1,
            0,
            "a label that is not the expected one asks for no key"
        );
    }
}

mod given_an_encrypted_value_that_is_not_a_sequence {
    use super::*;

    #[tokio::test]
    async fn is_refused_as_not_an_array() {
        let (cipher, _) = recording_cipher().await;
        let one = ciphertext()
            .path(segment!("users"))
            .path(segment!("tags"))
            .encrypt("admin", &cipher.default_keyset())
            .await
            .expect("one tag should encrypt");

        let refused: Result<Vec<String>, _> = tags_of_a_user().decrypt(one, &cipher).await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAnArray),
            "the outputs of one value are not a sequence, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn asks_for_no_key() {
        let (cipher, sent) = recording_cipher().await;
        let one = ciphertext()
            .path(segment!("users"))
            .path(segment!("tags"))
            .encrypt("admin", &cipher.default_keyset())
            .await
            .expect("one tag should encrypt");

        let refused: Result<Vec<String>, _> = tags_of_a_user().decrypt(one, &cipher).await;

        assert!(refused.is_err(), "the value should be refused");
        assert_eq!(
            requests(&sent),
            (1, 0),
            "only the encryption should have asked for a key"
        );
    }
}
