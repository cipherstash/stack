//! The queries of a JSON document that a declaration encrypts:
//! `op::Contains`, `op::ContainedBy`, and `op::AtPath` of `op::Eq`,
//! `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`.
//!
//! Each query sends the term that the older query of a document field sends.
//! Each query finds the documents that it should, and no others. A query
//! that the older code refuses is refused here too, before any key is
//! requested.

mod common;

use common::{recording_cipher, stack_cipher};
use serde_json::{json, Value};
use stack_encrypt::context::{label, PathSegment, TenantId};
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _, Path};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::json::{
    JsonDocument, JsonLeafQuery, JsonOptions, JsonPlaintext, JsonQuery, JsonTree,
};
use stack_encrypt::index::TermError;
use stack_encrypt::{op, segment, CipherText, Error, KeysetCipher, StackCipherText};

/// The options of the profiles: the age and the time of each visit are
/// ordered.
fn options() -> JsonOptions {
    JsonOptions::new()
        .ordering(["$.age", "$.visits[*].at"])
        .expect("each path can be ordered")
}

/// The declaration of the profiles, with the ordered paths of [`options`].
fn json_profiles() -> JsonTree {
    json_tree().ordered(options().ordered)
}

/// The profiles of customers, under the paths `customers`, `profile`.
fn profiles() -> Path<Path<JsonTree, PathSegment>, PathSegment> {
    json_profiles()
        .path(segment!("customers"))
        .path(segment!("profile"))
}

/// The documents that the tests store, one for each row.
fn rows() -> Vec<Value> {
    vec![
        json!({
            "name": "Ada",
            "age": 35,
            "tags": ["admin", "staff"],
            "visits": [{"place": "home", "at": 15}, {"place": "work", "at": 9}],
            "active": true,
        }),
        json!({
            "name": "Bob",
            "age": 41,
            "tags": ["staff"],
            "visits": [{"place": "work", "at": 22}],
            "active": false,
        }),
        json!({
            "name": "Cy",
            "age": 28,
            "tags": [],
            "active": true,
        }),
        json!({
            "name": "Dee",
            "tags": ["guest"],
        }),
    ]
}

/// The node under `key` in `outputs`.
fn node<'o>(outputs: &'o StackCipherText, key: &str) -> &'o StackCipherText {
    let CipherText::Map(nodes) = outputs else {
        panic!("expected a map of outputs, got: {outputs:?}");
    };
    nodes
        .iter()
        .find_map(|(name, node)| (name == key).then_some(node))
        .unwrap_or_else(|| panic!("expected a node under `{key}`, got: {outputs:?}"))
}

/// The bytes of the term under `json`.
fn term(outputs: &StackCipherText) -> Vec<u8> {
    match node(outputs, "json") {
        CipherText::Term(term) => term.as_bytes().to_vec(),
        other => panic!("expected a term under `json`, got: {other:?}"),
    }
}

/// The bytes of the two terms under `json`: the low bound, then the high
/// bound.
fn range(outputs: &StackCipherText) -> (Vec<u8>, Vec<u8>) {
    match node(outputs, "json") {
        CipherText::Sequence(terms) => match terms.as_slice() {
            [CipherText::Term(low), CipherText::Term(high)] => {
                (low.as_bytes().to_vec(), high.as_bytes().to_vec())
            }
            other => panic!("expected two terms, got: {other:?}"),
        },
        other => panic!("expected a sequence under `json`, got: {other:?}"),
    }
}

/// The keys of the nodes of `outputs`, in order.
fn keys(outputs: &StackCipherText) -> Vec<String> {
    let CipherText::Map(nodes) = outputs else {
        panic!("expected a map of outputs, got: {outputs:?}");
    };
    nodes.iter().map(|(key, _)| key.clone()).collect()
}

/// The containment query that `outputs` sends.
fn json_query(outputs: &StackCipherText) -> JsonQuery {
    serde_json::from_slice(&term(outputs)).expect("the term should be a containment query")
}

/// The ordering operand that `outputs` sends.
fn operand(outputs: &StackCipherText) -> JsonLeafQuery {
    serde_json::from_slice(&term(outputs)).expect("the term should be an ordering operand")
}

/// The stored document under `json`.
fn stored_document(outputs: &StackCipherText) -> JsonDocument {
    serde_json::from_slice(&term(outputs)).expect("the term should be a stored document")
}

/// How many keys the cipher was asked to generate or to retrieve.
fn keys_requested(sent: &std::sync::Mutex<common::SentDescriptors>) -> usize {
    let sent = sent.lock().expect("lock");
    sent.generated().len() + sent.retrieved().len()
}

/// How many times the cipher loaded the index key of a keyset since
/// [`recorded`] returned.
fn index_keys_loaded(sent: &std::sync::Mutex<common::SentDescriptors>) -> usize {
    sent.lock().expect("lock").index_loads
}

/// A cipher over the recording source. `init` loads the index key of the
/// default keyset. So this sets the count of loads to 0 after `init`.
async fn recorded() -> (
    stack_encrypt::StackCipher<common::RecordingSource>,
    std::sync::Arc<std::sync::Mutex<common::SentDescriptors>>,
) {
    let (cipher, sent) = recording_cipher().await;
    sent.lock().expect("lock").index_loads = 0;
    (cipher, sent)
}

/// Whether `document` has a leaf at the selector of `query` with an
/// ordering term for which `holds` is true. `holds` takes the stored term,
/// then the term of the query. Ordering terms compare as bytes.
fn has_ordered_leaf(
    document: &JsonDocument,
    query: &JsonLeafQuery,
    holds: impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    document.entries().iter().any(|entry| {
        entry.selector()[..] == query.selector().as_bytes()[..]
            && entry
                .ordering_term()
                .is_some_and(|stored| holds(stored, query.ordering_term()))
    })
}

/// The documents of [`rows`], each stored by [`profiles`].
async fn stored_rows<K>(keyset: &KeysetCipher<'_, K>) -> Vec<JsonDocument>
where
    K: 'static + stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync,
{
    let mut documents = Vec::new();
    for row in rows() {
        let outputs = profiles()
            .encrypt(JsonPlaintext::from(row), keyset)
            .await
            .expect("the document should be sealed");
        documents.push(stored_document(&outputs));
    }
    documents
}

/// The names of the rows for which `found` is true.
fn names(found: impl Fn(&JsonDocument) -> bool, documents: &[JsonDocument]) -> Vec<String> {
    rows()
        .iter()
        .zip(documents)
        .filter(|(_, document)| found(document))
        .map(|(row, _)| row["name"].as_str().expect("a name").to_owned())
        .collect()
}

/// A query of each operator finds the rows that it should, and no others,
/// as PostgreSQL answers the query over the plaintexts.
mod given_documents_that_the_declaration_stores {
    use super::*;

    #[tokio::test]
    async fn contains_finds_the_rows_that_hold_the_document() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let documents = stored_rows(&keyset).await;

        for (document, expected) in [
            (json!({"name": "Ada"}), vec!["Ada"]),
            (json!({"tags": ["staff"]}), vec!["Ada", "Bob"]),
            (json!({"visits": [{"place": "work"}]}), vec!["Ada", "Bob"]),
            (json!({"active": true, "tags": ["admin"]}), vec!["Ada"]),
            (json!({"name": "Eve"}), vec![]),
        ] {
            let query = profiles()
                .query::<op::Contains>()
                .encrypt(document.clone(), &keyset)
                .await
                .expect("the query should be derived");
            let sent = json_query(&query);

            assert_eq!(
                names(|stored| sent.matches(stored.selector_set()), &documents),
                expected,
                "the rows that contain {document}"
            );
        }
    }

    #[tokio::test]
    async fn contained_by_finds_the_rows_that_the_document_holds() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let documents = stored_rows(&keyset).await;
        let mut larger = rows()[2].clone();
        larger["nickname"] = json!("C");

        for (document, expected) in [
            (larger, vec!["Cy"]),
            (rows()[3].clone(), vec!["Dee"]),
            (json!({"name": "Ada"}), vec![]),
        ] {
            let query = profiles()
                .query::<op::ContainedBy>()
                .encrypt(JsonPlaintext::from(document.clone()), &keyset)
                .await
                .expect("the query should be derived");
            let sent = json_query(&query);

            assert_eq!(
                names(
                    |stored| sent.selector_set().contains(stored.selector_set()),
                    &documents
                ),
                expected,
                "the rows contained by {document}"
            );
        }
    }

    #[tokio::test]
    async fn equality_at_a_path_finds_the_rows_with_the_scalar_there() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let documents = stored_rows(&keyset).await;
        let at = |path: &'static str, value: Value| (path, value);

        for ((path, value), expected) in [
            (at("$.name", json!("Bob")), vec!["Bob"]),
            (at("$.tags[*]", json!("staff")), vec!["Ada", "Bob"]),
            (at("$.visits[*].place", json!("home")), vec!["Ada"]),
            (at("$.active", json!(true)), vec!["Ada", "Cy"]),
            (at("$.age", json!(41)), vec!["Bob"]),
            (at("$.age", json!(40)), vec![]),
        ] {
            let query = match &value {
                Value::String(text) => {
                    profiles()
                        .query::<op::AtPath<op::Eq>>()
                        .encrypt((path, text.clone()), &keyset)
                        .await
                }
                Value::Bool(flag) => {
                    profiles()
                        .query::<op::AtPath<op::Eq>>()
                        .encrypt((path, *flag), &keyset)
                        .await
                }
                Value::Number(number) => {
                    profiles()
                        .query::<op::AtPath<op::Eq>>()
                        .encrypt((path, number.as_i64().expect("an integer")), &keyset)
                        .await
                }
                other => panic!("no case gives {other}"),
            }
            .expect("the query should be derived");
            let sent = json_query(&query);

            assert_eq!(
                names(|stored| sent.matches(stored.selector_set()), &documents),
                expected,
                "the rows with {value} at {path}"
            );
        }
    }

    /// `()` asks for a JSON `null` at a path. A document with no node at
    /// the path, or with another value there, does not match.
    #[tokio::test]
    async fn a_null_at_a_path_finds_the_rows_with_null_there() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let mut documents = Vec::new();
        for document in [
            json!({"name": "Ada", "left_at": null}),
            json!({"name": "Bob", "left_at": "2026-12-01"}),
            json!({"name": "Cy"}),
        ] {
            let outputs = profiles()
                .encrypt(JsonPlaintext::from(document), &keyset)
                .await
                .expect("the document should be sealed");
            documents.push(stored_document(&outputs));
        }
        let query = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.left_at", ()), &keyset)
            .await
            .expect("the query should be derived");
        let sent = json_query(&query);

        let found: Vec<bool> = documents
            .iter()
            .map(|stored| sent.matches(stored.selector_set()))
            .collect();
        assert_eq!(
            found,
            [true, false, false],
            "only the document with a null at `$.left_at` should match"
        );
    }

    #[tokio::test]
    async fn an_ordering_at_a_path_finds_the_rows_whose_leaf_compares() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let documents = stored_rows(&keyset).await;

        let lt = profiles()
            .query::<op::AtPath<op::Lt>>()
            .encrypt(("$.age", 35), &keyset)
            .await
            .expect("the query should be derived");
        let lte = profiles()
            .query::<op::AtPath<op::Lte>>()
            .encrypt(("$.age", 35), &keyset)
            .await
            .expect("the query should be derived");
        let gt = profiles()
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.age", 35), &keyset)
            .await
            .expect("the query should be derived");
        let gte = profiles()
            .query::<op::AtPath<op::Gte>>()
            .encrypt(("$.age", 35), &keyset)
            .await
            .expect("the query should be derived");
        let late = profiles()
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.visits[*].at", 20u64), &keyset)
            .await
            .expect("the query should be derived");

        let found = |outputs: &StackCipherText, holds: fn(&[u8], &[u8]) -> bool| {
            let operand = operand(outputs);
            names(
                |stored| has_ordered_leaf(stored, &operand, holds),
                &documents,
            )
        };
        assert_eq!(
            [
                found(&lt, |stored, query| stored < query),
                found(&lte, |stored, query| stored <= query),
                found(&gt, |stored, query| stored > query),
                found(&gte, |stored, query| stored >= query),
                found(&late, |stored, query| stored > query),
            ],
            [
                vec!["Cy"],
                vec!["Ada", "Cy"],
                vec!["Bob"],
                vec!["Ada", "Bob"],
                vec!["Bob"],
            ],
            "the rows below, at or below, above, and at or above 35, then the rows with a visit after 20"
        );
    }

    #[tokio::test]
    async fn between_at_a_path_finds_the_rows_whose_leaf_is_in_the_range() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let documents = stored_rows(&keyset).await;

        let query = profiles()
            .query::<op::AtPath<op::Between>>()
            .encrypt(("$.age", (30, 41)), &keyset)
            .await
            .expect("the query should be derived");
        let (low, high) = range(&query);
        let low: JsonLeafQuery = serde_json::from_slice(&low).expect("the low bound");
        let high: JsonLeafQuery = serde_json::from_slice(&high).expect("the high bound");

        assert_eq!(
            names(
                |stored| {
                    has_ordered_leaf(stored, &low, |stored, query| stored >= query)
                        && has_ordered_leaf(stored, &high, |stored, query| stored <= query)
                },
                &documents
            ),
            vec!["Ada", "Bob"],
            "the rows aged 30 to 41"
        );
    }

    #[tokio::test]
    async fn a_query_under_a_partition_finds_only_the_rows_of_the_partition() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let tenant = |id: u64| profiles().partition(TenantId(id));
        let mut documents = Vec::new();
        for id in [7, 8] {
            let outputs = tenant(id)
                .encrypt(JsonPlaintext::from(rows()[0].clone()), &keyset)
                .await
                .expect("the document should be sealed");
            documents.push(stored_document(&outputs));
        }

        let query = tenant(7)
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.name", "Ada"), &keyset)
            .await
            .expect("the query should be derived");
        let sent = json_query(&query);

        assert_eq!(
            documents
                .iter()
                .map(|stored| sent.matches(stored.selector_set()))
                .collect::<Vec<_>>(),
            [true, false],
            "the query of tenant 7 should find the row of tenant 7 only"
        );
    }

    #[tokio::test]
    async fn a_query_of_a_declaration_with_a_bind_is_the_query_without_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let bound = profiles()
            .bind(stack_encrypt::context::UniqueId(42u64))
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.age", 30), &keyset)
            .await
            .expect("the query should be derived");
        let unbound = profiles()
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.age", 30), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&bound),
            term(&unbound),
            "a term is never derived under a bind"
        );
    }

    #[tokio::test]
    async fn writes_the_label_of_its_path_before_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let query = json_profiles()
            .path(label(segment!("customers")))
            .query::<op::Contains>()
            .encrypt(json!({"name": "Ada"}), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "json"],
            "the label of the path, then the term"
        );
    }
}

/// A query that the older code refuses is refused before any key is
/// requested. That includes the index key of the keyset. The keyset is one
/// that no call has loaded yet. So a refusal after the load of its index
/// key would fail the test.
mod given_a_query_that_the_older_code_refuses {
    use super::*;

    /// A keyset that `init` does not load: only the default keyset is
    /// loaded.
    const NOT_LOADED: uuid::Uuid = uuid::Uuid::from_u128(7);

    /// A path one level deeper than a document can be.
    fn too_deep() -> String {
        format!("${}", ".a".repeat(128))
    }

    #[tokio::test]
    async fn refuses_an_ordering_at_a_path_that_is_not_ordered() {
        let (cipher, sent) = recorded().await;

        let error = profiles()
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.name", "Ada"), &cipher.keyset(NOT_LOADED))
            .await
            .err();

        assert!(
            matches!(error, Some(Error::Term(TermError::JsonPathNotOrdered))),
            "an ordering at a path that is not ordered should be refused, got: {error:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    #[tokio::test]
    async fn refuses_a_range_at_a_path_that_is_not_ordered() {
        let (cipher, sent) = recorded().await;

        let error = profiles()
            .query::<op::AtPath<op::Between>>()
            .encrypt(
                ("$.visits[*].place", ("a", "m")),
                &cipher.keyset(NOT_LOADED),
            )
            .await
            .err();

        assert!(
            matches!(error, Some(Error::Term(TermError::JsonPathNotOrdered))),
            "a range at a path that is not ordered should be refused, got: {error:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    #[tokio::test]
    async fn refuses_an_ordering_at_a_position() {
        let (cipher, sent) = recorded().await;

        let error = profiles()
            .query::<op::AtPath<op::Lt>>()
            .encrypt(("$.visits[0].at", 10u64), &cipher.keyset(NOT_LOADED))
            .await
            .err();

        assert!(
            matches!(error, Some(Error::Term(TermError::JsonOrderingAtPosition))),
            "an ordering at a position should be refused, got: {error:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    #[tokio::test]
    async fn refuses_equality_at_a_position() {
        let (cipher, sent) = recorded().await;

        let error = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.tags[0]", "admin"), &cipher.keyset(NOT_LOADED))
            .await
            .err();

        let reason = match &error {
            Some(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        };
        assert_eq!(
            (reason, keys_requested(&sent), index_keys_loaded(&sent)),
            (Some(Reason::JsonPathPosition), 0, 0),
            "equality at a position should be refused before any key, got: {error:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_deeper_than_a_document() {
        let (cipher, sent) = recorded().await;
        let keyset = cipher.keyset(NOT_LOADED);

        let eq = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt((too_deep(), 1), &keyset)
            .await
            .err();
        let gte = profiles()
            .query::<op::AtPath<op::Gte>>()
            .encrypt((&too_deep(), 1), &keyset)
            .await
            .err();

        assert!(
            matches!(eq, Some(Error::Term(TermError::JsonTooDeep)))
                && matches!(gte, Some(Error::Term(TermError::JsonTooDeep))),
            "a path deeper than a document should be refused, got: {eq:?} and {gte:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    #[tokio::test]
    async fn refuses_a_document_deeper_than_the_index_reads() {
        let (cipher, sent) = recorded().await;
        let keyset = cipher.keyset(NOT_LOADED);
        let deep = (0..128).fold(json!(1), |inner, _| json!([inner]));

        let contains = profiles()
            .query::<op::Contains>()
            .encrypt(deep.clone(), &keyset)
            .await
            .err();
        let contained_by = profiles()
            .query::<op::ContainedBy>()
            .encrypt(deep, &keyset)
            .await
            .err();

        assert!(
            matches!(contains, Some(Error::Term(TermError::JsonTooDeep)))
                && matches!(contained_by, Some(Error::Term(TermError::JsonTooDeep))),
            "a document that is too deep should be refused, got: {contains:?} and {contained_by:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    /// A document far deeper than any stack can recurse through. The
    /// query refuses it, and wipes it without recursion. So the query
    /// returns its refusal on a small stack.
    #[test]
    fn refuses_a_document_nested_far_past_any_stack() {
        common::on_a_small_stack(|| async {
            let (cipher, sent) = recorded().await;
            let deep = common::nested_arrays(common::FAR_PAST_ANY_STACK);

            let contains = profiles()
                .query::<op::Contains>()
                .encrypt(deep, &cipher.keyset(NOT_LOADED))
                .await
                .err();

            assert!(
                matches!(contains, Some(Error::Term(TermError::JsonTooDeep))),
                "the document should be refused as too deep, got: {contains:?}"
            );
            assert_eq!(keys_requested(&sent), 0, "no key should be requested");
            assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
        });
    }

    #[tokio::test]
    async fn refuses_a_path_that_does_not_parse() {
        let (cipher, sent) = recorded().await;

        let error = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.name[", "Ada"), &cipher.keyset(NOT_LOADED))
            .await
            .err();

        assert!(
            matches!(error, Some(Error::Term(TermError::JsonPath(_)))),
            "a path that does not parse should be refused, got: {error:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }

    #[tokio::test]
    async fn refuses_a_number_that_json_has_no_kind_for() {
        let (cipher, sent) = recorded().await;
        let keyset = cipher.keyset(NOT_LOADED);

        let eq = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.age", f64::NAN), &keyset)
            .await
            .err();
        let lt = profiles()
            .query::<op::AtPath<op::Lt>>()
            .encrypt(("$.age", f64::INFINITY), &keyset)
            .await
            .err();
        let between = profiles()
            .query::<op::AtPath<op::Between>>()
            .encrypt(("$.age", (0.0, f64::NEG_INFINITY)), &keyset)
            .await
            .err();

        for error in [&eq, &lt, &between] {
            assert!(
                matches!(error, Some(Error::Term(TermError::JsonNumberNotFinite))),
                "a number that JSON has no kind for should be refused, got: {error:?}"
            );
        }
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }
}

/// A stored `JsonPlaintext` that nests deeper than 127 levels is refused
/// before any key is requested. A query never finds it, because no row
/// contains it. The keyset is one that no call has loaded yet. So a refusal
/// after the load of its index key would fail the test. The declaration's
/// own tests cover the document at the top of a call.
mod given_a_stored_document_deeper_than_the_limit {
    use super::*;
    use stack_encrypt::encrypt::{record, RecordDeclaration as _};
    use stack_encrypt::Encrypt;

    /// A keyset that `init` does not load: only the default keyset is
    /// loaded.
    const NOT_LOADED: uuid::Uuid = uuid::Uuid::from_u128(7);

    /// A user, with the profile that the record stores.
    #[derive(Encrypt)]
    struct User {
        email: String,
        profile: JsonPlaintext,
    }

    /// 128 arrays, one inside another: one level more than a document can
    /// nest.
    fn too_deep() -> JsonPlaintext {
        JsonPlaintext::from((0..128).fold(json!(1), |inner, _| Value::Array(vec![inner])))
    }

    /// In a field of a record, the `JsonPlaintext` refuses itself before
    /// it writes its text. So the refusal is its own source error. The
    /// place of the refusal has no step. A struct or a map that nests too
    /// deep is refused in the walk instead, with the place of the field.
    #[tokio::test]
    async fn refuses_it_in_a_field_of_a_record_with_its_own_error() {
        let (cipher, sent) = recorded().await;
        let users = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_profiles().path(segment!("profile")));
        let user = User {
            email: "ada@example.com".to_owned(),
            profile: too_deep(),
        };

        let refused = users.encrypt(user, &cipher.keyset(NOT_LOADED)).await.err();

        let (reason, steps, cause) = match &refused {
            Some(Error::Input(refusal)) => (
                refusal.reason(),
                refusal.location().map(|location| location.steps().len()),
                std::error::Error::source(refusal.as_ref()).map(ToString::to_string),
            ),
            other => panic!("expected an input refusal, got: {other:?}"),
        };
        assert_eq!(
            (reason, steps),
            (Some(Reason::SourceFailed), Some(0)),
            "the value's own error, with no step, should be given"
        );
        assert!(
            cause.is_some_and(|cause| cause.contains("deeper than 127 levels")),
            "the cause should say that the document is too deep, got: {refused:?}"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        assert_eq!(index_keys_loaded(&sent), 0, "no index key should be loaded");
    }
}

/// Each query sends the bytes of the older query of a document field, for
/// the same keyset, context, options, and value. Each side has a new cipher
/// of one seed. So the order of the selectors of a containment query is
/// the same on both sides too.
#[cfg(feature = "test-support")]
mod given_the_older_query_of_a_document_field {
    use super::*;
    use common::{deterministic_cipher, DeterministicSource};
    use stack_encrypt::context::Scope;
    use stack_encrypt::index::json::JsonDocument as StoredDocument;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::StackCipher;
    use zeroize::Zeroize;

    const SEED: [u8; 32] = [0x4a; 32];

    /// A customer, with the profile that the record stores.
    #[derive(Zeroize)]
    struct Customer {
        profile: JsonPlaintext,
    }

    /// The profile is stored under `customers/profile`, with the options
    /// of [`options`].
    #[derive(EncryptTarget)]
    #[stash(struct = Customer, scope = "customers")]
    #[allow(dead_code)] // only queried
    struct EncryptedCustomer {
        #[stash(json(ordered = { "$.age": u32, "$.visits[*].at": u64 }))]
        profile: StoredDocument,
    }

    /// A new cipher of the seed.
    async fn cipher() -> StackCipher<DeterministicSource> {
        deterministic_cipher(SEED).await
    }

    /// The JSON text of a term of the older query.
    fn bytes(term: &impl serde::Serialize) -> Vec<u8> {
        serde_json::to_vec(term).expect("a query term is written")
    }

    #[tokio::test]
    async fn contains_sends_the_older_json_query() {
        let document = json!({"name": "Ada", "tags": ["staff"], "visits": [{"at": 15}]});
        let older = cipher().await;
        let older = EncryptedCustomer::PROFILE
            .contains(document.clone())
            .encrypt(&older.default_keyset())
            .await
            .expect("the older query");
        let declared = cipher().await;
        let declared = profiles()
            .query::<op::Contains>()
            .encrypt(document, &declared.default_keyset())
            .await
            .expect("the query");

        assert_eq!(
            term(&declared),
            bytes(&older),
            "`op::Contains` should send the `JsonQuery` of `contains`"
        );
    }

    #[tokio::test]
    async fn contained_by_sends_the_older_json_query() {
        let document = json!({"name": "Ada", "age": 35});
        let older = cipher().await;
        let older = EncryptedCustomer::PROFILE
            .contained_by(document.clone())
            .encrypt(&older.default_keyset())
            .await
            .expect("the older query");
        let declared = cipher().await;
        let declared = profiles()
            .query::<op::ContainedBy>()
            .encrypt(document, &declared.default_keyset())
            .await
            .expect("the query");

        assert_eq!(
            term(&declared),
            bytes(&older),
            "`op::ContainedBy` should send the `JsonQuery` of `contained_by`"
        );
    }

    #[tokio::test]
    async fn equality_at_a_path_sends_the_older_json_query() {
        let older = cipher().await;
        let older = EncryptedCustomer::PROFILE
            .at_text_path("$.visits[*].place")
            .eq("home")
            .encrypt(&older.default_keyset())
            .await
            .expect("the older query");
        let declared = cipher().await;
        let declared = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.visits[*].place", "home"), &declared.default_keyset())
            .await
            .expect("the query");

        assert_eq!(
            term(&declared),
            bytes(&older),
            "`op::AtPath<op::Eq>` should send the `JsonQuery` of `eq`"
        );
    }

    /// `()` sends the `JsonQuery` of the older `is_null`, byte for byte.
    #[tokio::test]
    async fn a_null_at_a_path_sends_the_older_json_query() {
        let older = cipher().await;
        let older = EncryptedCustomer::PROFILE
            .at_text_path("$.left_at")
            .is_null()
            .encrypt(&older.default_keyset())
            .await
            .expect("the older query");
        let declared = cipher().await;
        let declared = profiles()
            .query::<op::AtPath<op::Eq>>()
            .encrypt(("$.left_at", ()), &declared.default_keyset())
            .await
            .expect("the query");

        assert_eq!(
            term(&declared),
            bytes(&older),
            "`()` at a path should send the `JsonQuery` of `is_null`"
        );
    }

    #[tokio::test]
    async fn each_ordering_sends_the_older_operand() {
        let older = cipher().await;
        let keyset = older.default_keyset();
        let reference = || EncryptedCustomer::PROFILE.at_text_path("$.age");
        let older = [
            reference().lt(35).encrypt(&keyset).await,
            reference().lte(35).encrypt(&keyset).await,
            reference().gt(35).encrypt(&keyset).await,
            reference().gte(35).encrypt(&keyset).await,
        ]
        .map(|query| bytes(&query.expect("the older query")));
        let declared = cipher().await;
        let keyset = declared.default_keyset();
        let declared = [
            profiles()
                .query::<op::AtPath<op::Lt>>()
                .encrypt(("$.age", 35), &keyset)
                .await,
            profiles()
                .query::<op::AtPath<op::Lte>>()
                .encrypt(("$.age", 35), &keyset)
                .await,
            profiles()
                .query::<op::AtPath<op::Gt>>()
                .encrypt(("$.age", 35), &keyset)
                .await,
            profiles()
                .query::<op::AtPath<op::Gte>>()
                .encrypt(("$.age", 35), &keyset)
                .await,
        ]
        .map(|query| term(&query.expect("the query")));

        for ((operator, declared), older) in ["Lt", "Lte", "Gt", "Gte"]
            .into_iter()
            .zip(declared)
            .zip(older)
        {
            assert_eq!(
                declared, older,
                "`op::AtPath<op::{operator}>` should send the operand of the older ordering"
            );
        }
    }

    #[tokio::test]
    async fn between_sends_the_older_operands() {
        let older = cipher().await;
        let (low, high) = EncryptedCustomer::PROFILE
            .at_text_path("$.visits[*].at")
            .between(9u64, 15u64)
            .encrypt(&older.default_keyset())
            .await
            .expect("the older query");
        let declared = cipher().await;
        let declared = profiles()
            .query::<op::AtPath<op::Between>>()
            .encrypt(
                ("$.visits[*].at", (9u64, 15u64)),
                &declared.default_keyset(),
            )
            .await
            .expect("the query");

        assert_eq!(
            range(&declared),
            (bytes(&low), bytes(&high)),
            "`op::AtPath<op::Between>` should send the operands of `between`"
        );
    }

    /// A query under the partition `tenant_id` has the selector that the
    /// older code derives under the same context. The context of a scope of
    /// the derive is not the context of a partition. So the older terms come
    /// from `json_terms`, the target that the field reference runs.
    #[tokio::test]
    async fn a_query_under_a_partition_has_the_older_selector() {
        use stack_encrypt::context::CallerContext;
        use stack_encrypt::index::json::JsonPath;
        use stack_encrypt::target::{json_terms, Owned};
        use stack_encrypt::{IntoContext as _, Label};

        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let paths = Label::parse("customers/profile").expect("a label");
        let context = (paths, ("tenant_id", 7u64)).into_context();
        let terms = keyset
            .run(
                json_terms::<_, Owned>(options()),
                json!({"age": 30}),
                CallerContext::from(Scope::new(context)),
            )
            .await
            .expect("the older terms");
        let older = terms
            .selector(&JsonPath::parse("$.age").expect("a path"))
            .expect("the document has a node at the path");
        let declared = profiles()
            .partition(TenantId(7u64))
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.age", 30), &keyset)
            .await
            .expect("the query");

        assert_eq!(
            operand(&declared).selector().as_bytes(),
            older.as_bytes(),
            "the selector should be derived under the paths and the partition"
        );
    }
}
