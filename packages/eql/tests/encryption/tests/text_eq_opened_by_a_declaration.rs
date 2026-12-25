//! A declaration opens a stored `TextEq`.
//!
//! A `TextEq` is a reader. It gives a visitor the outputs of its
//! declaration: `c`, the label of the path from `i`, each label of `l`,
//! then the term from `hm`. So `stored.transcode()` gives the
//! `StackCipherText` that the declaration decrypts.
//!
//! The declaration compares each label with its own path, partition, and
//! bind. A `TextEq` for another column or another tenant is refused before
//! any key is requested. A declaration with a labelled partition or bind
//! opens the `TextEq` that it stored. So does the same declaration with
//! that partition or bind not labelled: it does not read the label.
//!
//! The older target opens a `TextEq` that the declaration stored. The test
//! of that is `has_a_c_that_the_older_target_opens`, in
//! `text_eq_from_declaration.rs`. The test there named
//! `opens_the_c_of_the_older_target` opens a `TextEq` of the older target
//! with the declaration.

mod common;

use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use eql_bindings::v4::terms::{Ciphertext, Hmac256};
use eql_bindings::v4::text::TextEq;
use eql_bindings::Identifier;
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::sealed::Reader as _;
use stack_encrypt::{
    segment, CipherText, EncryptInto as _, Error, SealedValueError, StackCipher, StackCipherText,
};

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// The cipher of the tests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// What the key source of the tests has been asked for.
type Calls = Arc<Mutex<common::Calls>>;

/// [`EMAIL`], stored by the declaration of the column `users`, `email`: a
/// ciphertext with an equality index. Each segment of the path is a label.
async fn users_email(cipher: &Cipher) -> TextEq {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// [`EMAIL`], stored by the declaration of the column `users`, `name`.
async fn users_name(cipher: &Cipher) -> TextEq {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("name")))
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// [`EMAIL`], as the older target stores it in the column `users`,
/// `email`.
async fn older(cipher: &Cipher) -> TextEq {
    EMAIL
        .to_owned()
        .encrypt_into_with_context(
            &cipher.default_keyset(),
            Identifier::for_column("users", "email").expect("a column"),
        )
        .await
        .expect("the older target should seal the value")
}

/// `stored`, opened by the declaration of the column `users`, `email`.
async fn opened(stored: TextEq, cipher: &Cipher) -> Result<String, Error> {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .decrypt(stored.transcode()?, cipher)
        .await
}

/// `stored`, with `i` naming `table`, `column`.
fn with_i(stored: TextEq, table: &str, column: &str) -> TextEq {
    TextEq {
        i: Identifier {
            t: table.to_owned(),
            c: column.to_owned(),
        },
        ..stored
    }
}

/// The number of data keys that the key source has been asked for.
fn keys_requested(calls: &Calls) -> usize {
    let calls = calls.lock().unwrap();
    calls.generate.len() + calls.retrieve.len()
}

/// Whether `result` is the refusal of a context that differs.
fn is_context_mismatch(result: &Result<String, Error>) -> bool {
    matches!(result, Err(Error::ContextMismatch { .. }))
}

/// Whether `result` is the refusal of a label whose frame is not the frame
/// of a label value.
fn is_refused_for_not_label(result: &Result<String, Error>) -> bool {
    matches!(result, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NotLabel))
}

/// [`EMAIL`], stored by the declaration of the column `users`, `email`, in
/// the partition of `tenant` and bound to the row 9. The partition and the
/// bind are labels.
async fn of_tenant(tenant: u64, cipher: &Cipher) -> TextEq {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .partition(label(TenantId(tenant)))
        .bind(label(UniqueId(9u64)))
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// `stored`, opened by the declaration of the column `users`, `email`, in
/// the partition of tenant 42 and bound to the row 9, each a label.
async fn opened_as_tenant_42(stored: TextEq, cipher: &Cipher) -> Result<String, Error> {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .partition(label(TenantId(42u64)))
        .bind(label(UniqueId(9u64)))
        .decrypt(stored.transcode()?, cipher)
        .await
}

/// `stored`, with `l` read from `labels`, a JSON object.
fn with_l(stored: TextEq, labels: serde_json::Value) -> Result<TextEq, serde_json::Error> {
    let mut json = serde_json::to_value(stored).expect("a TextEq is JSON");
    json["l"] = labels;
    serde_json::from_value(json)
}

/// The base64 of the label under `key` in the JSON of `stored`.
fn label_base64(stored: &TextEq, key: &str) -> String {
    let json = serde_json::to_value(stored).expect("a TextEq is JSON");
    json["l"][key]
        .as_str()
        .unwrap_or_else(|| panic!("expected `l.{key}` in {json}"))
        .to_owned()
}

/// A plain copy of a tree: each node with its bytes. A `CipherText` has
/// no `PartialEq`, and the `Debug` of a term or a frame hides its bytes.
#[derive(Debug, PartialEq)]
enum Shape {
    Single(Vec<u8>),
    Map(Vec<(String, Shape)>),
    Term(Vec<u8>),
    Label(Vec<u8>),
    Other(String),
}

impl Shape {
    /// The shape of `tree`.
    fn of(tree: &StackCipherText) -> Self {
        match tree {
            CipherText::Single(leaf) => Self::Single(leaf.to_bytes()),
            CipherText::Map(entries) => Self::Map(
                entries
                    .iter()
                    .map(|(key, node)| (key.clone(), Self::of(node)))
                    .collect(),
            ),
            CipherText::Term(term) => Self::Term(term.as_bytes().to_vec()),
            CipherText::Label(frame) => Self::Label(frame.0.clone()),
            other => Self::Other(format!("{other:?}")),
        }
    }

    /// The keys of this map, in order.
    fn keys(&self) -> Vec<&str> {
        match self {
            Self::Map(entries) => entries.iter().map(|(key, _)| key.as_str()).collect(),
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }
}

mod given_a_text_eq_that_the_declaration_stored {
    use super::*;

    #[tokio::test]
    async fn opens_with_the_declaration() {
        let (cipher, _) = common::cipher().await;

        let opened = opened(users_email(&cipher).await, &cipher)
            .await
            .expect("the declaration should open the TextEq that it stored");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_with_the_declaration_after_a_round_trip_through_json() {
        let (cipher, _) = common::cipher().await;
        let json = serde_json::to_string(&users_email(&cipher).await).expect("a TextEq is JSON");

        let stored: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");
        let opened = opened(stored, &cipher)
            .await
            .expect("the declaration should open the TextEq read from its JSON");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn gives_back_the_outputs_of_the_declaration() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        let written = Shape::of(&outputs);

        let stored: TextEq = outputs.transcode().expect("a TextEq");
        let given: StackCipherText = stored.transcode().expect("the outputs");

        assert_eq!(
            Shape::of(&given),
            written,
            "the TextEq should give each node that the declaration wrote, with the same bytes"
        );
    }

    #[tokio::test]
    async fn gives_c_path_and_eq_in_the_order_of_the_declaration() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        assert_eq!(
            Shape::of(&outputs).keys(),
            ["c", "path", "eq"],
            "the declaration should write `c`, `path`, then `eq`"
        );

        let stored: TextEq = outputs.transcode().expect("a TextEq");
        let given: StackCipherText = stored.transcode().expect("the outputs");

        assert_eq!(Shape::of(&given).keys(), ["c", "path", "eq"]);
    }

    #[tokio::test]
    async fn builds_the_same_text_eq_from_the_outputs_that_it_gives() {
        let (cipher, _) = common::cipher().await;
        let stored = users_email(&cipher).await;

        let rebuilt: TextEq = stored
            .clone()
            .transcode::<StackCipherText>()
            .expect("the outputs")
            .transcode()
            .expect("a TextEq");

        assert_eq!(rebuilt, stored);
    }
}

mod given_a_text_eq_that_the_older_target_stored {
    use super::*;

    #[tokio::test]
    async fn opens_with_the_declaration_after_a_round_trip_through_json() {
        let (cipher, _) = common::cipher().await;
        let json = serde_json::to_string(&older(&cipher).await).expect("a TextEq is JSON");

        let stored: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");
        let opened = opened(stored, &cipher)
            .await
            .expect("the declaration should open the TextEq of the older target");

        assert_eq!(opened, EMAIL);
    }
}

mod given_a_text_eq_for_another_column {
    use super::*;

    /// `stored`, opened by the declaration of the column `users`,
    /// `email`, with the number of keys requested while it was opened.
    async fn refused(
        stored: TextEq,
        cipher: &Cipher,
        calls: &Calls,
    ) -> (Result<String, Error>, usize) {
        let before = keys_requested(calls);
        let result = opened(stored, cipher).await;
        (result, keys_requested(calls) - before)
    }

    #[tokio::test]
    async fn refuses_an_i_that_names_another_table() {
        let (cipher, calls) = common::cipher().await;
        let stored = with_i(users_email(&cipher).await, "accounts", "email");

        let (result, requested) = refused(stored, &cipher, &calls).await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(requested, 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_i_that_names_another_column() {
        let (cipher, calls) = common::cipher().await;
        let stored = with_i(users_email(&cipher).await, "users", "name");

        let (result, requested) = refused(stored, &cipher, &calls).await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(requested, 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_i_with_the_table_and_the_column_swapped() {
        let (cipher, calls) = common::cipher().await;
        let stored = with_i(users_email(&cipher).await, "email", "users");

        let (result, requested) = refused(stored, &cipher, &calls).await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(requested, 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_i_that_names_no_column() {
        let (cipher, calls) = common::cipher().await;
        let long = "a".repeat(64);
        let names = [
            ("", "email"),
            ("users", ""),
            ("", ""),
            ("users/email", ""),
            ("users", "email/name"),
            ("users", long.as_str()),
            ("users\0", "email"),
            (" users", "email "),
        ];

        for (table, column) in names {
            let stored = with_i(users_email(&cipher).await, table, column);

            let (result, requested) = refused(stored, &cipher, &calls).await;

            assert!(
                is_context_mismatch(&result),
                "table {table:?}, column {column:?}, got: {result:?}"
            );
            assert_eq!(
                requested, 0,
                "table {table:?}, column {column:?}: no key should be requested"
            );
        }
    }

    #[tokio::test]
    async fn is_refused_by_the_declaration_of_another_path() {
        let (cipher, calls) = common::cipher().await;
        let stored = users_email(&cipher).await;
        let before = keys_requested(&calls);

        let result: Result<String, Error> = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }
}

mod given_a_text_eq_that_a_declaration_with_a_labelled_partition_stored {
    use super::*;

    /// [`EMAIL`], stored by the declaration of the column `users`,
    /// `email`, in the partition of tenant 42. The partition is a label.
    async fn stored(cipher: &Cipher) -> TextEq {
        ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(42u64)))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextEq")
    }

    #[tokio::test]
    async fn opens_with_the_same_declaration() {
        let (cipher, _) = common::cipher().await;
        let stored = stored(&cipher).await;
        assert_eq!(stored.l.keys().collect::<Vec<_>>(), ["tenant_id"]);

        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(42u64)))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await
            .expect("the same declaration should open the TextEq that it stored");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_with_the_declaration_whose_partition_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let stored = stored(&cipher).await;

        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(TenantId(42u64))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await
            .expect("the same partition, not a label, should open the TextEq");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn is_refused_by_the_declaration_of_another_tenant() {
        let (cipher, calls) = common::cipher().await;
        let stored = stored(&cipher).await;
        let before = keys_requested(&calls);

        let result: Result<String, Error> = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(7u64)))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn opens_with_a_given_partition_that_reads_the_tenant_from_l() {
        let (cipher, _) = common::cipher().await;
        let stored = stored(&cipher).await;

        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(given::<TenantId<u64>>()))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("a given partition should read the tenant from `l`");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn is_refused_by_a_given_partition_that_expects_another_tenant() {
        let (cipher, calls) = common::cipher().await;
        let stored = stored(&cipher).await;
        let before = keys_requested(&calls);

        let result: Result<String, Error> = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(given::<TenantId<u64>>()))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn the_tenant_of_a_given_partition_is_stored_in_l() {
        let (cipher, _) = common::cipher().await;
        let given_stored: TextEq = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(given::<TenantId<u64>>()))
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(42u64))
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextEq");

        assert_eq!(
            label_base64(&given_stored, "tenant_id"),
            label_base64(&stored(&cipher).await, "tenant_id"),
            "a given tenant 42 should store the label of a tenant 42 in the declaration"
        );
        let opened = opened_as_tenant_42_without_a_bind(given_stored, &cipher)
            .await
            .expect("the declaration of tenant 42 should open it");
        assert_eq!(opened, EMAIL);
    }

    /// `stored`, opened by the declaration of the column `users`, `email`,
    /// in the partition of tenant 42, a label.
    async fn opened_as_tenant_42_without_a_bind(
        stored: TextEq,
        cipher: &Cipher,
    ) -> Result<String, Error> {
        ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(42u64)))
            .decrypt(stored.transcode()?, cipher)
            .await
    }
}

mod given_a_text_eq_that_a_declaration_with_a_labelled_bind_stored {
    use super::*;

    /// [`EMAIL`], stored by the declaration of the column `users`,
    /// `email`, bound to the row 9. The bind is a label.
    async fn stored(cipher: &Cipher) -> TextEq {
        ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .bind(label(UniqueId(9u64)))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextEq")
    }

    #[tokio::test]
    async fn opens_with_the_same_declaration() {
        let (cipher, _) = common::cipher().await;
        let stored = stored(&cipher).await;
        assert_eq!(stored.l.keys().collect::<Vec<_>>(), ["unique_id"]);

        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .bind(label(UniqueId(9u64)))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await
            .expect("the same declaration should open the TextEq that it stored");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_with_the_declaration_whose_bind_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let stored = stored(&cipher).await;

        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .bind(UniqueId(9u64))
            .decrypt(stored.transcode().expect("the outputs"), &cipher)
            .await
            .expect("the same bind, not a label, should open the TextEq");

        assert_eq!(opened, EMAIL);
    }
}

mod given_a_text_eq_with_a_labelled_partition_and_bind {
    use super::*;

    /// The outputs of the declaration of tenant 42 and row 9.
    async fn outputs(cipher: &Cipher) -> StackCipherText {
        ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(42u64)))
            .bind(label(UniqueId(9u64)))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value")
    }

    #[tokio::test]
    async fn opens_with_the_same_declaration() {
        let (cipher, _) = common::cipher().await;

        let opened = opened_as_tenant_42(of_tenant(42, &cipher).await, &cipher)
            .await
            .expect("the same declaration should open the TextEq that it stored");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn gives_back_the_outputs_of_the_declaration_in_their_order() {
        let (cipher, _) = common::cipher().await;
        let outputs = outputs(&cipher).await;
        let written = Shape::of(&outputs);
        assert_eq!(
            written.keys(),
            ["c", "path", "tenant_id", "unique_id", "eq"],
            "the declaration should write `c`, `path`, each label, then `eq`"
        );

        let stored: TextEq = outputs.transcode().expect("a TextEq");
        let given: StackCipherText = stored.transcode().expect("the outputs");

        assert_eq!(
            Shape::of(&given),
            written,
            "the TextEq should give each node that the declaration wrote, with the same bytes, in the same order"
        );
    }

    #[tokio::test]
    async fn builds_the_same_text_eq_from_the_outputs_that_it_gives() {
        let (cipher, _) = common::cipher().await;
        let stored = of_tenant(42, &cipher).await;

        let rebuilt: TextEq = stored
            .clone()
            .transcode::<StackCipherText>()
            .expect("the outputs")
            .transcode()
            .expect("a TextEq");

        assert_eq!(rebuilt, stored);
    }

    #[tokio::test]
    async fn opens_after_a_round_trip_through_json() {
        let (cipher, _) = common::cipher().await;
        let json = serde_json::to_string(&of_tenant(42, &cipher).await).expect("a TextEq is JSON");

        let stored: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");
        let opened = opened_as_tenant_42(stored, &cipher)
            .await
            .expect("the declaration should open the TextEq read from its JSON");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_with_the_keys_of_l_in_another_order() {
        let (cipher, _) = common::cipher().await;
        let stored = of_tenant(42, &cipher).await;
        let tenant = format!(r#""tenant_id":"{}""#, label_base64(&stored, "tenant_id"));
        let row = format!(r#""unique_id":"{}""#, label_base64(&stored, "unique_id"));
        let json = serde_json::to_string(&stored).expect("a TextEq is JSON");
        let in_order = format!("{tenant},{row}");
        assert!(json.contains(&in_order), "{json}");

        let swapped: TextEq =
            serde_json::from_str(&json.replace(&in_order, &format!("{row},{tenant}")))
                .expect("the JSON is a TextEq");
        let opened = opened_as_tenant_42(swapped, &cipher)
            .await
            .expect("the order of the keys of `l` should not matter");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn refuses_an_l_with_another_tenant() {
        let (cipher, calls) = common::cipher().await;
        let of_tenant_7 = of_tenant(7, &cipher).await;
        let stored = with_l(
            of_tenant(42, &cipher).await,
            serde_json::json!({
                "tenant_id": label_base64(&of_tenant_7, "tenant_id"),
                "unique_id": label_base64(&of_tenant_7, "unique_id"),
            }),
        )
        .expect("a TextEq");
        let before = keys_requested(&calls);

        let result = opened_as_tenant_42(stored, &cipher).await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_the_labels_of_the_partition_and_the_bind_swapped() {
        let (cipher, calls) = common::cipher().await;
        let of_42 = of_tenant(42, &cipher).await;
        let stored = with_l(
            of_42.clone(),
            serde_json::json!({
                "tenant_id": label_base64(&of_42, "unique_id"),
                "unique_id": label_base64(&of_42, "tenant_id"),
            }),
        )
        .expect("a TextEq");
        let before = keys_requested(&calls);

        let result = opened_as_tenant_42(stored, &cipher).await;

        assert!(is_context_mismatch(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }
}

mod given_a_text_eq_whose_l_cannot_be_read {
    use super::*;

    #[tokio::test]
    async fn refuses_json_whose_l_is_not_base64() {
        let (cipher, _) = common::cipher().await;

        let refused = with_l(
            of_tenant(42, &cipher).await,
            serde_json::json!({ "tenant_id": "not base64!", "unique_id": "BwkAAAAAAAAA" }),
        )
        .unwrap_err();

        assert!(
            refused
                .to_string()
                .starts_with("the label `tenant_id` is not base64"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn refuses_a_frame_that_is_not_a_label_value() {
        let (cipher, calls) = common::cipher().await;
        let of_42 = of_tenant(42, &cipher).await;
        let stored = with_l(
            of_42.clone(),
            serde_json::json!({
                "tenant_id": STANDARD.encode([0xFF]),
                "unique_id": label_base64(&of_42, "unique_id"),
            }),
        )
        .expect("a TextEq");
        let before = keys_requested(&calls);

        let result = opened_as_tenant_42(stored, &cipher).await;

        assert!(is_refused_for_not_label(&result), "got: {result:?}");
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_label_under_a_key_of_another_output() {
        let (cipher, _) = common::cipher().await;
        let of_42 = of_tenant(42, &cipher).await;

        for key in ["c", "path", "eq"] {
            let stored = with_l(
                users_email(&cipher).await,
                serde_json::json!({ key: label_base64(&of_42, "tenant_id") }),
            )
            .expect("a TextEq");

            let given = stored.transcode::<StackCipherText>();

            assert!(
                matches!(given, Err(Error::UnsupportedShape)),
                "a label under `{key}`, got: {given:?}"
            );
        }
    }
}

mod given_a_text_eq_with_a_label_that_the_declaration_does_not_name {
    use super::*;

    #[tokio::test]
    async fn opens_and_does_not_read_the_label() {
        let (cipher, _) = common::cipher().await;
        let of_42 = of_tenant(42, &cipher).await;
        let stored = with_l(
            users_email(&cipher).await,
            serde_json::json!({ "tenant_id": label_base64(&of_42, "tenant_id") }),
        )
        .expect("a TextEq");

        let opened = opened(stored, &cipher)
            .await
            .expect("a declaration with no partition should not read `tenant_id`");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_when_that_label_is_not_a_label_value() {
        let (cipher, _) = common::cipher().await;
        let stored = with_l(
            users_email(&cipher).await,
            serde_json::json!({ "tenant_id": STANDARD.encode([0xFF]) }),
        )
        .expect("a TextEq");

        let opened = opened(stored, &cipher)
            .await
            .expect("a label that the declaration does not name should not be read");

        assert_eq!(opened, EMAIL);
    }
}

mod given_a_text_eq_whose_c_cannot_be_read {
    use super::*;

    /// `stored`, with `c` replaced by `c`.
    fn with_c(stored: TextEq, c: String) -> TextEq {
        TextEq {
            c: Ciphertext(c),
            ..stored
        }
    }

    /// The error that refused `result`, as a `T`.
    fn refusal<T: std::error::Error + 'static>(result: &Result<String, Error>) -> Option<&T> {
        match result {
            Err(Error::Other(error)) => error.downcast_ref::<T>(),
            _ => None,
        }
    }

    #[tokio::test]
    async fn refuses_a_c_with_another_prefix() {
        let (cipher, calls) = common::cipher().await;
        let stored = users_email(&cipher).await;
        let other = stored.c.0.replacen("stack-encrypt:1:", "other:1:", 1);
        let before = keys_requested(&calls);

        let result = opened(with_c(stored, other), &cipher).await;

        assert!(
            matches!(&result, Err(Error::Other(error))
                if error.to_string() == "unsupported EQL ciphertext producer or version"),
            "got: {result:?}"
        );
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_c_that_is_not_base64() {
        let (cipher, calls) = common::cipher().await;
        let stored = users_email(&cipher).await;
        let before = keys_requested(&calls);

        let result = opened(
            with_c(stored, "stack-encrypt:1:not base64!".to_owned()),
            &cipher,
        )
        .await;

        assert!(
            refusal::<base64::DecodeError>(&result).is_some(),
            "got: {result:?}"
        );
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_c_that_is_not_a_sealed_value() {
        let (cipher, calls) = common::cipher().await;
        let stored = users_email(&cipher).await;
        let not_sealed = format!("stack-encrypt:1:{}", STANDARD.encode([0xFF]));
        let before = keys_requested(&calls);

        let result = opened(with_c(stored, not_sealed), &cipher).await;

        assert!(
            refusal::<SealedValueError>(&result).is_some(),
            "got: {result:?}"
        );
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_hm_that_is_not_hex() {
        let (cipher, calls) = common::cipher().await;
        let stored = TextEq {
            hm: Hmac256("zz".to_owned()),
            ..users_email(&cipher).await
        };
        let before = keys_requested(&calls);

        let result = opened(stored, &cipher).await;

        // The message of the error of the `hex` crate. This crate does not
        // name that crate.
        assert!(
            matches!(&result, Err(Error::Other(error))
                if error.to_string() == "Invalid character 'z' at position 0"),
            "got: {result:?}"
        );
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }
}

mod given_a_c_from_another_column {
    use super::*;

    #[tokio::test]
    async fn fails_to_open_under_the_i_of_this_column() {
        let (cipher, _) = common::cipher().await;
        let other = users_name(&cipher).await;
        let stored = TextEq {
            c: other.c,
            ..users_email(&cipher).await
        };

        let result = opened(stored, &cipher).await;

        assert!(
            matches!(result, Err(Error::Aead)),
            "a `c` sealed for another column should fail to authenticate, got: {result:?}"
        );
    }
}

/// Needs an EQL v4 installation. A `TextEq` with `l` is a value of the
/// domain `eql_v4_text_eq`. Its `hm` finds it with `=`. PostgreSQL gives
/// the `jsonb` back with the keys in an order of its own, and the same
/// declaration opens it.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_a_text_eq_with_labels_and_finds_it_by_equality() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE text_eq_labels (id int PRIMARY KEY, email public.eql_v4_text_eq);",
    )
    .unwrap();
    let stored = runtime.block_on(of_tenant(42, &cipher));
    let other = runtime.block_on(users_email(&cipher));
    assert_eq!(
        stored.l.keys().collect::<Vec<_>>(),
        ["tenant_id", "unique_id"]
    );
    for (id, value) in [(1, &stored), (2, &other)] {
        let json = serde_json::to_string(value).expect("a TextEq is JSON");
        db.execute(
            "INSERT INTO text_eq_labels VALUES ($1, $2::text::jsonb::public.eql_v4_text_eq)",
            &[&id, &json],
        )
        .expect("the domain should take a TextEq with `l`");
    }
    let query = serde_json::json!({ "v": 4, "i": stored.i, "hm": stored.hm }).to_string();

    let rows = db
        .query(
            "SELECT id, email::text FROM text_eq_labels \
             WHERE email = $1::text::jsonb::eql_v4.query_text_eq ORDER BY id",
            &[&query],
        )
        .unwrap();

    assert_eq!(
        rows.iter().map(|r| r.get::<_, i32>(0)).collect::<Vec<_>>(),
        [1],
        "the `hm` of the row with `l` should find it"
    );
    let read: TextEq =
        serde_json::from_str(rows[0].get::<_, &str>(1)).expect("the jsonb is a TextEq");
    assert_eq!(read, stored, "the row should read back as the same TextEq");
    let opened = runtime
        .block_on(opened_as_tenant_42(read, &cipher))
        .expect("the same declaration should open the row");
    assert_eq!(opened, EMAIL);
}
