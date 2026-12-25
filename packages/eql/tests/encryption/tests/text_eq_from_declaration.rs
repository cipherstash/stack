//! A `TextEq` built from the outputs of a declaration, against the
//! `TextEq` of the older target.
//!
//! The declaration has an equality index, and a path of two segments, each
//! one a label: the table, then the column. `transcode` builds a `TextEq`
//! from its outputs. For one keyset, value, and column, the `TextEq` of the
//! declaration has the `v`, the `i`, and the `hm` of the older `TextEq`.
//! A sealed value has a new nonce each time, so the bytes of `c` are not
//! compared. Each side opens the `c` of the other side instead.
//!
//! A label other than the path, such as the tenant of a labelled
//! partition, is stored in `l`: the frame of the declaration, in base64. A declaration with no such label gives a `TextEq` with no `l`.
//!
//! The other tests give the visitor outputs that it refuses, and outputs
//! with a node that a `TextEq` does not store.

mod common;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use eql_bindings::encryption::{IdentifierError, NativeCiphertextVisitor as NativeLeaf};
use eql_bindings::v4::terms::Ciphertext;
use eql_bindings::v4::text::TextEq;
use eql_bindings::Identifier;
use stack_encrypt::context::{label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ore, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::TermBytesError;
use stack_encrypt::sealed::{Reader as _, Transcode as _};
use stack_encrypt::{
    segment, CipherText, DecryptFrom as _, EncryptInto as _, Error, NonEmpty, PassthroughFrame,
    StackCipher, StackCipherText, Term,
};

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// The cipher of the tests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// The column `users`, `email`, as the older target takes it.
fn users_email() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "email").expect("a column")
}

/// [`EMAIL`], sealed by a ciphertext with an equality index, under the
/// path `users`, `email`. Each segment is a label.
async fn declared(cipher: &Cipher) -> StackCipherText {
    ciphertext()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration should seal the value")
}

/// [`EMAIL`], as the older target stores it in the column `users`,
/// `email`.
async fn older(cipher: &Cipher) -> TextEq {
    EMAIL
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), users_email())
        .await
        .expect("the older target should seal the value")
}

/// The `TextEq` of `outputs`.
fn text_eq(outputs: StackCipherText) -> Result<TextEq, Error> {
    outputs.transcode()
}

/// Each output of `outputs`, under its key, in order.
fn entries(outputs: StackCipherText) -> Vec<(String, StackCipherText)> {
    match outputs {
        CipherText::Map(entries) => entries,
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The output of `outputs` under `key`.
fn output(outputs: StackCipherText, key: &str) -> StackCipherText {
    entries(outputs)
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, node)| node)
        .unwrap_or_else(|| panic!("expected an output `{key}`"))
}

/// The nodes of `outputs` under `c`, `path`, and `eq`, in that order.
fn nodes(outputs: StackCipherText) -> (StackCipherText, StackCipherText, StackCipherText) {
    let mut entries = entries(outputs);
    let mut take = |key: &str| {
        let at = entries
            .iter()
            .position(|(name, _)| name == key)
            .unwrap_or_else(|| panic!("expected an output `{key}`"));
        entries.remove(at).1
    };
    let (c, path) = (take("c"), take("path"));
    (c, path, take("eq"))
}

/// The bytes of the label under `key` in `outputs`.
fn label_bytes(outputs: &StackCipherText, key: &str) -> Vec<u8> {
    match outputs {
        CipherText::Map(entries) => entries
            .iter()
            .find_map(|(name, node)| match node {
                CipherText::Label(frame) if name == key => Some(frame.0.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected a label `{key}`")),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of the label under `key` in `stored`, from its JSON: the
/// base64 under `l`, decoded.
fn stored_label_bytes(stored: &TextEq, key: &str) -> Vec<u8> {
    let json = serde_json::to_value(stored).expect("a TextEq is JSON");
    let encoded = json["l"][key]
        .as_str()
        .unwrap_or_else(|| panic!("expected `l.{key}` in {json}"));
    STANDARD.decode(encoded).expect("`l` should be base64")
}

/// The keys of `outputs`, in order.
fn keys(outputs: &StackCipherText) -> Vec<&str> {
    match outputs {
        CipherText::Map(entries) => entries.iter().map(|(key, _)| key.as_str()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// A map of `entries`, in order.
fn map<const N: usize>(entries: [(&str, StackCipherText); N]) -> StackCipherText {
    CipherText::Map(
        entries
            .into_iter()
            .map(|(key, node)| (key.to_owned(), node))
            .collect(),
    )
}

/// `stored` as JSON text, with a placeholder in place of `c`.
fn json_without_c(stored: &TextEq) -> String {
    let placeholder = TextEq {
        c: Ciphertext("<c>".to_owned()),
        ..stored.clone()
    };
    serde_json::to_string(&placeholder).expect("a TextEq is JSON")
}

/// Whether `result` is the refusal of a shape.
fn is_unsupported_shape(result: &Result<TextEq, Error>) -> bool {
    matches!(result, Err(Error::UnsupportedShape))
}

mod given_the_outputs_of_a_declaration {
    use super::*;

    #[tokio::test]
    async fn builds_the_v_the_i_and_the_hm_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared = text_eq(declared(&cipher).await).expect("a TextEq");
        let older = older(&cipher).await;

        assert_eq!(declared.v, older.v, "the two should have one `v`");
        assert_eq!(declared.i, older.i, "the two should have one `i`");
        assert_eq!(declared.hm, older.hm, "the two should have one `hm`");
    }

    #[tokio::test]
    async fn builds_by_transcode_what_the_visitor_builds_by_read() {
        let (cipher, _) = common::cipher().await;

        let transcoded = declared(&cipher)
            .await
            .transcode::<TextEq>()
            .expect("a TextEq");
        let read = declared(&cipher)
            .await
            .read(TextEq::visitor())
            .expect("a TextEq");

        assert_eq!(
            json_without_c(&transcoded),
            json_without_c(&read),
            "the two should have one `v`, one `i`, and one `hm`"
        );
        assert!(
            transcoded.c.0.starts_with("stack-encrypt:1:")
                && read.c.0.starts_with("stack-encrypt:1:"),
            "each `c` should start with the prefix of the older target"
        );
    }

    #[tokio::test]
    async fn writes_the_json_of_the_older_target_but_for_c() {
        let (cipher, _) = common::cipher().await;

        let declared = text_eq(declared(&cipher).await).expect("a TextEq");
        let older = older(&cipher).await;

        assert_eq!(
            json_without_c(&declared),
            json_without_c(&older),
            "the two should have the same keys, in the same order, and the same value under each key but `c`"
        );
        assert_eq!(
            json_without_c(&declared),
            r#"{"v":4,"i":{"t":"users","c":"email"},"c":"<c>","hm":"#.to_owned()
                + &serde_json::to_string(&older.hm).expect("hm is JSON")
                + "}",
            "the keys should be `v`, `i`, `c`, then `hm`"
        );
    }

    #[tokio::test]
    async fn writes_c_with_the_prefix_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared = text_eq(declared(&cipher).await).expect("a TextEq");

        assert!(
            declared.c.0.starts_with("stack-encrypt:1:"),
            "`c` should start with the prefix that the older target writes"
        );
    }

    #[tokio::test]
    async fn has_a_c_that_the_older_target_opens() {
        let (cipher, _) = common::cipher().await;

        let declared = text_eq(declared(&cipher).await).expect("a TextEq");
        let opened = String::decrypt_from_with_context(declared, &cipher, users_email())
            .await
            .expect("the older target should open the `c` of the declaration");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_the_c_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let older = older(&cipher).await;
        let leaf = older.c.read(NativeLeaf).expect("a sealed value");
        let path = output(declared(&cipher).await, "path");
        let opened: String = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .decrypt(map([("c", leaf), ("path", path)]), &cipher)
            .await
            .expect("the declaration should open the `c` of the older target");

        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn takes_the_nodes_in_any_order() {
        let (cipher, _) = common::cipher().await;
        let expected = text_eq(declared(&cipher).await).expect("a TextEq");

        let reversed =
            CipherText::Map(entries(declared(&cipher).await).into_iter().rev().collect());

        let built = text_eq(reversed).expect("a TextEq");
        assert_eq!((built.i, built.hm), (expected.i, expected.hm));
    }
}

mod given_a_node_that_a_text_eq_does_not_store {
    use super::*;

    #[tokio::test]
    async fn skips_the_term_of_another_index() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .index(ore::<String>())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        assert!(keys(&outputs).contains(&"ore"), "the outputs have `ore`");

        let built = text_eq(outputs).expect("a TextEq");

        assert_eq!(
            built.hm,
            older(&cipher).await.hm,
            "the equality term should be read, and the ORE term skipped"
        );
        assert!(
            built.l.is_empty(),
            "a term is not a label: got {:?}",
            built.l
        );
    }
}

mod given_a_label_other_than_the_path {
    use super::*;

    /// [`EMAIL`], sealed under the path `users`, `email`, with the
    /// partition of tenant 42 and the bind of row 9. Each is a label.
    async fn partition_and_bind(cipher: &Cipher) -> StackCipherText {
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
    async fn stores_the_label_of_a_partition_in_l() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(42u64)))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        let written = label_bytes(&outputs, "tenant_id");

        let built = text_eq(outputs).expect("a TextEq");

        assert_eq!(built.l.keys().collect::<Vec<_>>(), ["tenant_id"]);
        assert_eq!(
            stored_label_bytes(&built, "tenant_id"),
            written,
            "`l` should have the frame that the declaration wrote"
        );
        assert_eq!(
            built.i,
            users_email().into_inner(),
            "`i` should have the table and the column only"
        );
    }

    #[tokio::test]
    async fn stores_the_label_of_a_bind_in_l() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .bind(label(UniqueId(9u64)))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        let written = label_bytes(&outputs, "unique_id");

        let built = text_eq(outputs).expect("a TextEq");

        assert_eq!(built.l.keys().collect::<Vec<_>>(), ["unique_id"]);
        assert_eq!(stored_label_bytes(&built, "unique_id"), written);
    }

    #[tokio::test]
    async fn stores_the_labels_of_a_partition_and_a_bind_each_under_its_key() {
        let (cipher, _) = common::cipher().await;
        let outputs = partition_and_bind(&cipher).await;
        let tenant = label_bytes(&outputs, "tenant_id");
        let row = label_bytes(&outputs, "unique_id");

        let built = text_eq(outputs).expect("a TextEq");

        assert_eq!(
            built.l.keys().collect::<Vec<_>>(),
            ["tenant_id", "unique_id"]
        );
        assert_eq!(stored_label_bytes(&built, "tenant_id"), tenant);
        assert_eq!(stored_label_bytes(&built, "unique_id"), row);
        assert_ne!(tenant, row, "the two labels should have other bytes");
    }

    #[tokio::test]
    async fn writes_l_after_hm_in_the_json() {
        let (cipher, _) = common::cipher().await;

        let built = text_eq(partition_and_bind(&cipher).await).expect("a TextEq");

        assert_eq!(
            json_without_c(&built),
            format!(
                r#"{{"v":4,"i":{{"t":"users","c":"email"}},"c":"<c>","hm":{},"l":{{"tenant_id":"{}","unique_id":"{}"}}}}"#,
                serde_json::to_string(&built.hm).expect("hm is JSON"),
                STANDARD.encode(stored_label_bytes(&built, "tenant_id")),
                STANDARD.encode(stored_label_bytes(&built, "unique_id")),
            ),
            "the keys should be `v`, `i`, `c`, `hm`, then `l`"
        );
    }

    #[tokio::test]
    async fn reads_back_from_its_json_as_the_same_text_eq() {
        let (cipher, _) = common::cipher().await;
        let built = text_eq(partition_and_bind(&cipher).await).expect("a TextEq");

        let json = serde_json::to_string(&built).expect("a TextEq is JSON");
        let read: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");

        assert_eq!(read, built);
    }

    #[tokio::test]
    async fn reads_the_keys_of_l_in_any_order() {
        let (cipher, _) = common::cipher().await;
        let built = text_eq(partition_and_bind(&cipher).await).expect("a TextEq");
        let json = serde_json::to_string(&built).expect("a TextEq is JSON");
        let tenant = format!(
            r#""tenant_id":"{}""#,
            STANDARD.encode(stored_label_bytes(&built, "tenant_id"))
        );
        let row = format!(
            r#""unique_id":"{}""#,
            STANDARD.encode(stored_label_bytes(&built, "unique_id"))
        );
        let in_order = format!("{tenant},{row}");
        assert!(json.contains(&in_order), "{json}");

        let swapped = json.replace(&in_order, &format!("{row},{tenant}"));
        let read: TextEq = serde_json::from_str(&swapped).expect("the JSON is a TextEq");

        assert_eq!(read, built);
    }

    #[tokio::test]
    async fn reads_an_empty_l_as_no_labels() {
        let (cipher, _) = common::cipher().await;
        let built = text_eq(declared(&cipher).await).expect("a TextEq");
        let mut json = serde_json::to_value(&built).expect("a TextEq is JSON");
        assert!(json.get("l").is_none(), "no label, so no `l`");
        json["l"] = serde_json::json!({});

        let read: TextEq = serde_json::from_value(json).expect("the JSON is a TextEq");

        assert_eq!(read, built);
        assert!(read.l.is_empty());
    }

    #[tokio::test]
    async fn refuses_two_labels_under_one_key() {
        let (cipher, _) = common::cipher().await;
        let mut twice = entries(partition_and_bind(&cipher).await);
        twice.push((
            "tenant_id".to_owned(),
            CipherText::Label(PassthroughFrame(label_bytes(
                &partition_and_bind(&cipher).await,
                "tenant_id",
            ))),
        ));

        let built = text_eq(CipherText::Map(twice));

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_label_under_c() {
        let (cipher, _) = common::cipher().await;
        let (_, path, eq) = nodes(declared(&cipher).await);
        let tenant = label_bytes(&partition_and_bind(&cipher).await, "tenant_id");

        let built = text_eq(map([
            ("c", CipherText::Label(PassthroughFrame(tenant))),
            ("path", path),
            ("eq", eq),
        ]));

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }
}

mod given_outputs_that_a_text_eq_cannot_be_built_from {
    use super::*;

    #[tokio::test]
    async fn refuses_outputs_that_are_not_a_map() {
        let (cipher, _) = common::cipher().await;
        let leaf = output(declared(&cipher).await, "c");

        let built = text_eq(leaf);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_outputs_with_no_c() {
        let (cipher, _) = common::cipher().await;
        let outputs = declared(&cipher).await;
        let without_c = CipherText::Map(
            entries(outputs)
                .into_iter()
                .filter(|(key, _)| key != "c")
                .collect(),
        );

        let built = text_eq(without_c);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_path_that_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        assert_eq!(
            keys(&outputs),
            ["c", "eq"],
            "a path that is not a label writes no node"
        );

        let built = text_eq(outputs);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_path_of_three_segments() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("public")))
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");

        let built = text_eq(outputs);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_path_of_one_segment() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");

        let built = text_eq(outputs);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_outputs_with_no_equality_term() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");
        assert_eq!(keys(&outputs), ["c", "path"]);

        let built = text_eq(outputs);

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_term_under_c() {
        let (cipher, _) = common::cipher().await;
        // A second declaration, so that a node can be under two keys.
        let (_, path, eq) = nodes(declared(&cipher).await);
        let (_, _, other_eq) = nodes(declared(&cipher).await);

        let built = text_eq(map([("c", other_eq), ("path", path), ("eq", eq)]));

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_sealed_value_under_path() {
        let (cipher, _) = common::cipher().await;
        let (c, _, eq) = nodes(declared(&cipher).await);
        let (other_c, _, _) = nodes(declared(&cipher).await);

        let built = text_eq(map([("c", c), ("path", other_c), ("eq", eq)]));

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_a_label_under_eq() {
        let (cipher, _) = common::cipher().await;
        let (c, path, _) = nodes(declared(&cipher).await);
        let (_, other_path, _) = nodes(declared(&cipher).await);

        let built = text_eq(map([("c", c), ("path", path), ("eq", other_path)]));

        assert!(is_unsupported_shape(&built), "got: {built:?}");
    }

    #[tokio::test]
    async fn refuses_two_nodes_under_one_key() {
        let (cipher, _) = common::cipher().await;

        for key in ["c", "path", "eq"] {
            let repeated = output(declared(&cipher).await, key);
            let mut twice = entries(declared(&cipher).await);
            twice.push((key.to_owned(), repeated));

            let built = text_eq(CipherText::Map(twice));

            assert!(
                is_unsupported_shape(&built),
                "`{key}` twice, got: {built:?}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_a_column_longer_than_postgres_allows() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!(
                "a_column_name_of_sixty_four_bytes_is_one_byte_longer_than_allowe"
            )))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");

        let built = text_eq(outputs);

        let refused = match &built {
            Err(Error::Other(error)) => error.downcast_ref::<IdentifierError>(),
            _ => None,
        };
        assert_eq!(
            refused,
            Some(&IdentifierError::ColumnTooLong { bytes: 64 }),
            "got: {built:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_table_longer_than_postgres_allows() {
        let (cipher, _) = common::cipher().await;
        let outputs = ciphertext()
            .index(equality())
            .path(label(segment!(
                "a_table_name_of_sixty_four_bytes_is_one_byte_longer_than_allowed"
            )))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value");

        let built = text_eq(outputs);

        let refused = match &built {
            Err(Error::Other(error)) => error.downcast_ref::<IdentifierError>(),
            _ => None,
        };
        assert_eq!(
            refused,
            Some(&IdentifierError::TableTooLong { bytes: 64 }),
            "got: {built:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_term_with_the_length_of_no_equality_term() {
        let (cipher, _) = common::cipher().await;
        let (c, path, _) = nodes(declared(&cipher).await);
        let short = map([
            ("c", c),
            ("path", path),
            ("eq", CipherText::Term(Term::new(vec![0; 31]))),
        ]);

        let built = text_eq(short);

        let refused = match &built {
            Err(Error::Other(error)) => error.downcast_ref::<TermBytesError>(),
            _ => None,
        };
        assert_eq!(
            refused,
            Some(&TermBytesError::WrongEqualityTermLength(31)),
            "got: {built:?}"
        );
    }
}
