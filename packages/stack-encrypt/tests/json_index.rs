//! The JSON index end to end, with no database: a document seals into one
//! entry per node under one data key and opens again; the token chain
//! reaches every child from its parent's token and ordinal, and nothing
//! from any other token; a moved, reordered or regrafted entry fails to
//! open; and containment over the element-nested projection agrees with
//! PostgreSQL's `jsonb @>` on the design's corpus and on documents proptest
//! generates, through a Rust model of `jsonb @>` written here from the
//! rules PostgreSQL documents (the live oracle against PostgreSQL itself is
//! `packages/eql/tests/encryption/tests/json_tree.rs`).
//!
//! A document is sealed from a [`JsonPlaintext`], or by the
//! [`json_document`](stack_encrypt::target::json_document) operation where
//! a test sets the index's options, and every stored form opens to a
//! `JsonPlaintext`. A query is derived through a data plan (the `query`
//! module): the plan's one field is the column the documents are sealed
//! under, with the options they are sealed with, and the operand it derives
//! is read back into the typed [`JsonQuery`] or `JsonLeafQuery`, so the
//! checks here run over the bytes a binding sends. The data plan is behind
//! the `dynamic` feature, and so is every test that derives a query.
//!
//! Each `given_<scenario>` module is one situation, and each test in it is
//! named for what it expects. Shared setup is [`scenario`] and the helpers
//! below it; repeated checks are in [`assertions`]. The generated cases are
//! in [`given_generated_documents`]: a fixed ChaCha seed that
//! `PROPTEST_RNG_SEED` replaces, and a case count `PROPTEST_CASES` replaces.

// `.unwrap()` is how a test says "this cannot fail here".
#![allow(clippy::unwrap_used)]

mod common;

use common::stack_cipher;
use serde_json::{json, Map, Value};
use stack_encrypt::context::{AeadContext, CallerContext};
use stack_encrypt::eql_simulator;
#[cfg(feature = "dynamic")]
use stack_encrypt::index::json::JsonQuery;
use stack_encrypt::index::json::{
    JsonDocument, JsonExtracted, JsonNode, JsonOptions, JsonPath, JsonPlaintext, JsonSelector,
    JsonSubtree, JsonSubtreeKey, Tag,
};
use stack_encrypt::index::TermError;
use stack_encrypt::target::{DecryptField, Decryption, IndexSpec, Json};
use stack_encrypt::{nonempty, DecryptFrom, EncryptInto, Error, StackCipher};
use stack_kms::FakeDataKeySource;

// =============================================================================
// Setup
// =============================================================================

type Cipher = StackCipher<FakeDataKeySource>;

/// What most tests start from: a cipher over the fake key source and, for
/// the tests that derive a query, the data plan of a JSON column under
/// `users/profile` with the default options.
struct Scenario {
    cipher: Cipher,
    #[cfg(feature = "dynamic")]
    plan: query::Plan,
}

async fn scenario() -> Scenario {
    Scenario {
        cipher: stack_cipher().await,
        #[cfg(feature = "dynamic")]
        plan: plan(),
    }
}

fn context() -> CallerContext {
    CallerContext::from(nonempty!("users").with("profile"))
}

fn aead() -> AeadContext {
    AeadContext::from(nonempty!("users").with("profile"))
}

/// The column's data plan under the default options, the ones [`seal`]
/// seals with.
#[cfg(feature = "dynamic")]
fn plan() -> query::Plan {
    query::plan(&JsonOptions::default())
}

/// The options with `$.hello`, `$.number` and `$.flag` ordered.
fn ordered() -> JsonOptions {
    ordering(&["$.hello", "$.number", "$.flag"])
}

/// The column's data plan under [`ordered`]: it answers queries on
/// documents sealed with those options.
#[cfg(feature = "dynamic")]
fn ordered_plan() -> query::Plan {
    query::plan(&ordered())
}

/// The options with the root open.
fn open_root() -> JsonOptions {
    JsonOptions {
        sealed_root: false,
        ..JsonOptions::new()
    }
}

/// The options ordering `paths`.
fn ordering(paths: &[&str]) -> JsonOptions {
    JsonOptions::default().ordering(paths).unwrap()
}

/// The design's fixture document: `$`, `$.hello`, `$.nested`,
/// `$.nested.deep`, `$.nested.list`, `[0]`, `[0].x`, `[1]`, `[1].x`,
/// `$.number`. Its entries are stored in a random order (the root first),
/// so a test finds a node's entry by its path ([`at`]).
fn fixture() -> Value {
    json!({"hello": "world-1", "nested": {"deep": "constant", "list": [{"x": 1}, {"x": 2}]}, "number": 1})
}

/// How many nodes a value has.
fn nodes(value: &Value) -> usize {
    1 + match value {
        Value::Object(map) => map.values().map(nodes).sum(),
        Value::Array(items) => items.iter().map(nodes).sum(),
        _ => 0,
    }
}

/// Seal a [`JsonPlaintext`] into a document, under the default options.
async fn seal(cipher: &Cipher, value: &Value) -> JsonDocument {
    JsonPlaintext::from(value.clone())
        .encrypt_into_with_context(&cipher.default_keyset(), context())
        .await
        .expect("seals")
}

/// Seal through the JSON document target under `options`.
async fn seal_with(cipher: &Cipher, value: &Value, options: &JsonOptions) -> JsonDocument {
    try_seal(cipher, value, options).await.expect("seals")
}

async fn try_seal(
    cipher: &Cipher,
    value: &Value,
    options: &JsonOptions,
) -> Result<JsonDocument, Error> {
    cipher
        .default_keyset()
        .run(
            stack_encrypt::target::json_document::<_, stack_encrypt::target::Borrowed>(
                options.clone(),
            ),
            value,
            context(),
        )
        .await
}

/// The document a plaintext holds. An opened plaintext is wiped when it is
/// dropped and is not compared directly, so the helpers below hand a test
/// the document itself.
fn held(opened: JsonPlaintext) -> Value {
    opened.value().clone()
}

/// A stored document, opened under the suite's column.
async fn open(cipher: &Cipher, doc: JsonDocument) -> Result<Value, Error> {
    open_under(cipher, doc, aead()).await
}

/// A stored document, opened under `context`.
async fn open_under(
    cipher: &Cipher,
    doc: JsonDocument,
    context: AeadContext,
) -> Result<Value, Error> {
    JsonPlaintext::decrypt_from_with_context(doc, cipher, context)
        .await
        .map(held)
}

/// The entry `->` returned, opened to its value.
async fn open_extracted(cipher: &Cipher, entry: JsonExtracted) -> Result<Value, Error> {
    JsonPlaintext::decrypt_from_with_context(entry, cipher, aead())
        .await
        .map(held)
}

/// The rows of a read, opened as the one node at its path.
async fn open_one(cipher: &Cipher, rows: JsonSubtree) -> Result<Value, Error> {
    JsonPlaintext::decrypt_from_with_context(rows, cipher, aead())
        .await
        .map(held)
}

/// The rows of a read, opened as the node at its path, or none.
async fn open_option(cipher: &Cipher, rows: JsonSubtree) -> Result<Option<Value>, Error> {
    Option::<JsonPlaintext>::decrypt_from_with_context(rows, cipher, aead())
        .await
        .map(|opened| opened.map(held))
}

/// The rows of a read, opened as a list: one value per node its path names.
async fn open_list(cipher: &Cipher, rows: JsonSubtree) -> Result<Vec<Value>, Error> {
    Vec::<JsonPlaintext>::decrypt_from_with_context(rows, cipher, aead())
        .await
        .map(|opened| opened.into_iter().map(held).collect())
}

async fn subtree_key(
    cipher: &Cipher,
    path: &str,
    options: JsonOptions,
) -> Result<JsonSubtreeKey, Error> {
    cipher
        .default_keyset()
        .json_subtree_key(
            &JsonPath::parse(path).unwrap(),
            &options,
            nonempty!("users").with("profile"),
        )
        .await
}

/// The selector of `path` under the suite's column.
async fn selector_of(cipher: &Cipher, path: &str) -> JsonSelector {
    cipher
        .default_keyset()
        .json_selector(
            &JsonPath::parse(path).unwrap(),
            nonempty!("users").with("profile"),
        )
        .await
        .unwrap()
}

/// `node` as `->` on `path` returned it, opened by the selector derived
/// for `path`: the only way to open an extracted entry.
async fn extracted(cipher: &Cipher, path: &str, node: JsonNode) -> JsonExtracted {
    selector_of(cipher, path).await.open(node)
}

/// `rows` as the key derived for `path` opens them: the only way to build
/// a [`JsonSubtree`].
async fn keyed(cipher: &Cipher, path: &str, rows: Vec<JsonNode>) -> JsonSubtree {
    subtree_key(cipher, path, JsonOptions::default())
        .await
        .unwrap()
        .open(rows)
}

/// The slot the node at the concrete `path` is stored at, found as the
/// server finds it: by the self tag of the path's token, under the root
/// option of `options`.
async fn at_with(cipher: &Cipher, doc: &JsonDocument, path: &str, options: JsonOptions) -> usize {
    let key = subtree_key(cipher, path, options).await.unwrap();
    eql_simulator::find_by_token(doc, &key.token_bytes()[0])
        .unwrap_or_else(|| panic!("the document has {path}"))
        .0
}

/// [`at_with`] under the sealed root.
async fn at(cipher: &Cipher, doc: &JsonDocument, path: &str) -> usize {
    at_with(cipher, doc, path, JsonOptions::default()).await
}

/// The slots of `paths`, sorted: which entries a set of nodes is stored at.
async fn slots_of(cipher: &Cipher, doc: &JsonDocument, paths: &[&str]) -> Vec<usize> {
    let mut slots = Vec::with_capacity(paths.len());
    for path in paths {
        slots.push(at(cipher, doc, path).await);
    }
    slots.sort_unstable();
    slots
}

/// A projection as a set: every group's pairs and element groups sorted, so
/// two projections that hold the same pairs in the same groups compare
/// equal whatever their stored order (`jsonb @>` reads them as sets).
#[cfg(feature = "dynamic")]
fn as_set(q: &Value) -> Value {
    let mut sv = q["sv"].as_array().cloned().unwrap_or_default();
    sv.sort_by_key(|pair| pair.to_string());
    let mut el: Vec<Value> = q["el"]
        .as_array()
        .map(|groups| groups.iter().map(as_set).collect())
        .unwrap_or_default();
    el.sort_by_key(|group| group.to_string());
    json!({"sv": sv, "el": el})
}

/// Padded standard base64, as the SQL reads and writes it.
fn base64(bytes: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    Base64::encode_string(bytes)
}

/// The ordinals the read of `tokens` finds.
fn subtree_ordinals(doc: &JsonDocument, tokens: &[Tag]) -> Vec<usize> {
    eql_simulator::json_tree_subtree(doc, tokens)
        .iter()
        .map(|(j, _, _)| *j)
        .collect()
}

/// Node `j` as a walk returns it, `d` levels below where it started.
fn with_depth(doc: &JsonDocument, j: usize, d: u32) -> JsonNode {
    let mut wire = serde_json::to_value(eql_simulator::entry_row(doc, j).unwrap()).unwrap();
    wire["d"] = json!(d);
    serde_json::from_value(wire).unwrap()
}

/// The rows `json_tree_subtree(doc, key.tokens(), 0)` returns for `key`,
/// read here as the SQL reads them, each with its depth below the node its
/// token named.
fn read_rows(doc: &JsonDocument, key: &JsonSubtreeKey) -> Vec<JsonNode> {
    eql_simulator::json_tree_subtree(doc, &key.token_bytes())
        .iter()
        .map(|(j, _, d)| with_depth(doc, *j, *d))
        .collect()
}

/// PostgreSQL's `jsonb @>`, from its documented rules: an object contains
/// another when it has every key with a containing value; an array
/// contains another when every needle element is contained by some stored
/// element; a top-level array contains a scalar that is one of its
/// elements; scalars contain equal scalars, numbers by value.
fn pg_contains(stored: &Value, needle: &Value, top: bool) -> bool {
    match (stored, needle) {
        (Value::Object(a), Value::Object(b)) => b
            .iter()
            .all(|(k, vb)| a.get(k).is_some_and(|va| pg_contains(va, vb, false))),
        (Value::Array(a), Value::Array(b)) => b
            .iter()
            .all(|vb| a.iter().any(|va| pg_contains(va, vb, false))),
        (Value::Array(a), scalar) if top && !scalar.is_object() && !scalar.is_array() => {
            a.iter().any(|va| pg_contains(va, scalar, false))
        }
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Object(_) | Value::Array(_), _) | (_, Value::Object(_) | Value::Array(_)) => false,
        (a, b) => a == b,
    }
}

/// `<@` compares the same two projections the other way round. The one
/// case it cannot answer is a stored root scalar inside a needle root
/// array: a stored document carries no alternative pair, so the SQL answers
/// false where `jsonb` answers true, as the design's leakage table records
/// for v3's `@>`.
#[cfg(feature = "dynamic")]
fn scalar_in_array(stored: &Value, needle: &Value) -> bool {
    !stored.is_object() && !stored.is_array() && needle.is_array()
}

// =============================================================================
// Queries through a data plan
// =============================================================================

/// Queries on the suite's column, through a data plan, which names the
/// column's field, the operator and its input, and gets the operand to
/// bind: what a binding sends. A record field's reference derives the same
/// operands (`tests/json_field_references.rs`). Each helper here
/// derives one operator's operand and reads it back into the type that
/// serializes to it, [`JsonQuery`] or [`JsonLeafQuery`], so a test checks
/// the query a binding sends.
#[cfg(feature = "dynamic")]
mod query {
    use stack_encrypt::context::DeclaredContext;
    use stack_encrypt::dynamic::{
        self,
        frame::{Frame, OwnedFrame},
        record, Operand, QueryTerm, TargetDescriptor, TargetError, TargetOptions, TargetResolver,
        ValueKind,
    };
    use stack_encrypt::index::json::JsonLeafQuery;
    use stack_encrypt::{AsProtectedRef as _, KeysetCipher, Label, Pending};
    use stack_kms::{DataKeySource, IndexKeySource};

    use super::*;

    pub(super) use stack_encrypt::dynamic::record::Plan;
    pub(super) use stack_encrypt::dynamic::Op;

    /// The plan's one field: the column.
    const FIELD: &str = "profile";

    /// What the helpers run over: any key source a test builds its cipher
    /// on.
    pub(super) trait Source: DataKeySource + IndexKeySource + Send + Sync + 'static {}
    impl<K: DataKeySource + IndexKeySource + Send + Sync + 'static> Source for K {}

    /// A resolver holding one type, `JsonSearch`, which stores a document
    /// and so answers the JSON operators. The engine derives those
    /// operators itself, and this suite seals and opens its documents
    /// without a plan, so the resolver is asked for the type's description
    /// and nothing else.
    struct Documents;

    impl TargetResolver for Documents {
        fn targets(&self) -> Vec<TargetDescriptor> {
            vec![TargetDescriptor::new(
                "JsonSearch",
                "json",
                "",
                Some(ValueKind::Json),
                "public.eql_v4_json_search",
                vec!["json".to_string()],
                Some("JsonSearchQuery".to_string()),
                Some("eql_v4.query_json".to_string()),
                true,
                None,
            )
            .with_leaf_query_sql_domain("eql_v4.query_json_leaf")]
        }

        fn encrypt<'a, K: 'static>(
            &self,
            _: &str,
            _: Option<&TargetOptions>,
            _: &'a KeysetCipher<'_, K>,
            _: &Label,
            _: &DeclaredContext,
            _: Frame<'_>,
        ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
            unreachable!("these tests seal a document without a plan")
        }

        fn decrypt<'a, K: 'static>(
            &self,
            _: &str,
            _: &'a StackCipher<K>,
            _: &Label,
            _: &DeclaredContext,
            _: &[u8],
        ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
            unreachable!("these tests open a document without a plan")
        }

        fn query<'a, K: 'static>(
            &self,
            _: &str,
            _: &IndexSpec,
            _: &'a KeysetCipher<'_, K>,
            _: &Label,
            _: &DeclaredContext,
            _: Frame<'_>,
        ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
            unreachable!("the JSON operators are the engine's")
        }
    }

    /// The column as a data plan: one field under `users/profile`, the
    /// context the documents are sealed under ([`context`]), storing a
    /// document under `options`. A query derives the selectors a document
    /// sealed with the same options stores, so a test seals with the
    /// options it builds its plan from.
    pub(super) fn plan(options: &JsonOptions) -> Plan {
        let ordered: Vec<String> = options.ordered.iter().map(ToString::to_string).collect();
        let wire = json!({
            FIELD: {
                "context": ["users", "profile"],
                "type": "json",
                "null": "sql",
                "target": {
                    "name": "JsonSearch",
                    "options": {"sealed_root": options.sealed_root, "ordered": ordered}
                }
            }
        });
        let plan = record::Plan::from_frame_with(
            dynamic::frame::serde::to_vec(&wire)
                .unwrap()
                .as_protected_ref(),
            &Documents,
        )
        .unwrap();
        assert_eq!(
            plan.fields()[0].target_options(),
            Some(&TargetOptions::Json(options.clone())),
            "the plan resolved the options it was built from"
        );
        plan
    }

    /// A JSON value as a frame: what a binding sends as an operator's
    /// input.
    fn frame(input: &Value) -> OwnedFrame {
        OwnedFrame::from_buffer(dynamic::frame::serde::to_vec(input).unwrap()).unwrap()
    }

    /// The input of an operator that takes a document.
    fn document(value: &Value) -> Value {
        json!({"json": value.to_string()})
    }

    /// The input of an operator that takes a value at a path.
    fn at(path: &str, value: &Value) -> Value {
        json!({"path": path, "json": value.to_string()})
    }

    /// The input of `between_at`: the two bounds at a path.
    fn within(path: &str, low: &Value, high: &Value) -> Value {
        json!({"path": path, "low": low.to_string(), "high": high.to_string()})
    }

    /// The term `operator` derives for `input`, or the refusal: the data
    /// plan's own, or the index's as [`dynamic::Error::Cipher`].
    async fn term<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        operator: Op,
        input: &Value,
    ) -> Result<QueryTerm, dynamic::Error> {
        dynamic::query_term(keyset, plan, FIELD, operator, frame(input), &Documents)?
            .await
            .map_err(dynamic::Error::Cipher)
    }

    /// One EQL operand's JSON, read back into the query type that
    /// serializes to it. The type writes the same JSON again, so it holds
    /// everything the operand does.
    fn read<T>(bytes: &[u8]) -> T
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let wire: Value = serde_json::from_slice(bytes).unwrap();
        let query: T = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&query).unwrap(),
            wire,
            "the typed query is the operand"
        );
        query
    }

    /// A containment needle: the one operand of `contains`, `contained_by`
    /// and `eq_at`.
    async fn needle<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        operator: Op,
        input: &Value,
    ) -> Result<JsonQuery, dynamic::Error> {
        let term = term(keyset, plan, operator, input).await?;
        assert_eq!(term.domain(), Some("eql_v4.query_json"), "{operator:?}");
        match term.operand() {
            Operand::One(bytes) => Ok(read(bytes)),
            other => panic!("{operator:?} derives one needle, got {other:?}"),
        }
    }

    /// `column @> needle`.
    pub(super) async fn contains<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        value: &Value,
    ) -> Result<JsonQuery, dynamic::Error> {
        needle(keyset, plan, Op::Contains, &document(value)).await
    }

    /// `column <@ needle`.
    pub(super) async fn contained_by<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        value: &Value,
    ) -> Result<JsonQuery, dynamic::Error> {
        needle(keyset, plan, Op::ContainedBy, &document(value)).await
    }

    /// Equality with the scalar `value` at `path`.
    pub(super) async fn eq_at<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        path: &str,
        value: &Value,
    ) -> Result<JsonQuery, dynamic::Error> {
        needle(keyset, plan, Op::EqAt, &at(path, value)).await
    }

    /// An ordering (`Op::LtAt`, `Op::LteAt`, `Op::GtAt` or `Op::GteAt`)
    /// against `value` at `path`: the leaf operand the SQL compares with
    /// the stored leaf's.
    pub(super) async fn ordering_at<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        operator: Op,
        path: &str,
        value: &Value,
    ) -> Result<JsonLeafQuery, dynamic::Error> {
        assert!(
            matches!(operator, Op::LtAt | Op::LteAt | Op::GtAt | Op::GteAt),
            "{operator:?} is not an ordering at a path"
        );
        let term = term(keyset, plan, operator, &at(path, value)).await?;
        assert_eq!(
            term.domain(),
            Some("eql_v4.query_json_leaf"),
            "{operator:?}"
        );
        match term.operand() {
            Operand::One(bytes) => Ok(read(bytes)),
            other => panic!("{operator:?} derives one leaf operand, got {other:?}"),
        }
    }

    /// `between_at`: the leaf operands of the low bound and the high.
    pub(super) async fn between_at<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &Plan,
        path: &str,
        low: &Value,
        high: &Value,
    ) -> Result<(JsonLeafQuery, JsonLeafQuery), dynamic::Error> {
        let term = term(keyset, plan, Op::BetweenAt, &within(path, low, high)).await?;
        assert_eq!(term.domain(), Some("eql_v4.query_json_leaf"), "between_at");
        match term.operand() {
            Operand::Range { lo, hi } => Ok((read(lo), read(hi))),
            other => panic!("between_at derives a range, got {other:?}"),
        }
    }

    /// What a caller checks before it has a keyset: everything a query at
    /// a path is refused for, with no cipher.
    pub(super) fn check_at(
        plan: &Plan,
        operator: Op,
        path: &str,
        value: &Value,
    ) -> Result<(), dynamic::Error> {
        dynamic::check_query(plan, FIELD, operator, frame(&at(path, value)), &Documents)
    }

    /// [`check_at`] for `between_at`.
    pub(super) fn check_between_at(
        plan: &Plan,
        path: &str,
        low: &Value,
        high: &Value,
    ) -> Result<(), dynamic::Error> {
        dynamic::check_query(
            plan,
            FIELD,
            Op::BetweenAt,
            frame(&within(path, low, high)),
            &Documents,
        )
    }
}

// =============================================================================
// Round trips
// =============================================================================

mod given_a_document {
    use super::*;

    /// A document of every shape the index takes.
    fn values() -> Vec<Value> {
        vec![
            fixture(),
            json!({}),
            json!([]),
            json!("a"),
            json!(2.5),
            json!(null),
            json!(true),
            json!([[1, 2], [3, [4, {"a": null}]]]),
            json!({"a": {"b": {"c": {"d": [1, "x", false]}}}}),
            json!({"a": "b", "a b": 1, "é": [], "0": {}}),
            json!({"n": 18446744073709551615u64, "m": -9223372036854775808i64, "f": 1e300}),
        ]
    }

    #[tokio::test]
    async fn seals_one_entry_per_node_and_opens_again() {
        let Scenario { cipher, .. } = scenario().await;
        for value in values() {
            for options in [JsonOptions::default(), open_root()] {
                let what = format!("{value} under {options:?}");
                let doc = seal_with(&cipher, &value, &options).await;
                assertions::one_entry_per_node(&doc, &value, &what);
                assert_eq!(
                    doc.header().sealed_root(),
                    options.sealed_root,
                    "{what}: the header records whether the root is sealed"
                );
                assertions::opens_to(&cipher, doc, &value, &what).await;
            }
        }
    }
}

mod given_an_open_root {
    use super::*;

    /// A document sealed without the sealed root keeps the root as an
    /// ordinary node, and opens from its entries.
    #[tokio::test]
    async fn keeps_the_root_as_an_entry_and_opens_from_the_entries() {
        let Scenario { cipher, .. } = scenario().await;
        for value in [fixture(), json!({"": {}}), json!([[], {}, ""]), json!("a")] {
            let doc = seal_with(&cipher, &value, &open_root()).await;
            assert!(
                !doc.header().sealed_root(),
                "{value}: the header records the open root"
            );
            assertions::one_entry_per_node(&doc, &value, &value.to_string());
            assertions::opens_to(&cipher, doc, &value, &value.to_string()).await;
        }
    }
}

mod given_the_deepest_document {
    use super::*;

    /// The deepest document the index takes opens again under either root
    /// option, and one level deeper is refused when it is sealed, not when
    /// it is read. A sealed root's plaintext is the document as JSON, which
    /// `serde_json` reads back only to 128 levels of nesting.
    #[tokio::test]
    async fn opens_again_and_one_level_deeper_is_refused_when_sealed() {
        let Scenario { cipher, .. } = scenario().await;
        let arrays = |n: usize| (0..n).fold(json!(1), |inner, _| json!([inner]));
        let objects = |n: usize| (0..n).fold(json!("leaf"), |inner, _| json!({"k": inner}));
        for nested in [arrays, objects] {
            for options in [JsonOptions::default(), open_root()] {
                let deepest = nested(127);
                let doc = seal_with(&cipher, &deepest, &options).await;
                assertions::opens_to(
                    &cipher,
                    doc,
                    &deepest,
                    &format!("127 levels under {options:?}"),
                )
                .await;
                let refused = try_seal(&cipher, &nested(128), &options).await;
                assertions::refused_by_term(
                    &refused,
                    |e| matches!(e, TermError::JsonTooDeep),
                    &format!("128 levels under {options:?} is refused when sealed"),
                );
            }
        }
    }

    /// An empty container at the deepest level is itself the 128th nested
    /// container: `serde_json` refuses to read the document back, so the
    /// index refuses to seal it, under either root option, where a scalar at
    /// the same depth seals and opens.
    #[tokio::test]
    async fn an_empty_container_at_the_deepest_level_is_refused_when_sealed() {
        let Scenario { cipher, .. } = scenario().await;
        let arrays = (0..127).fold(json!([]), |inner, _| json!([inner]));
        let objects = (0..127).fold(json!({}), |inner, _| json!({"k": inner}));
        for deepest in [&arrays, &objects] {
            assert!(
                serde_json::from_str::<Value>(&deepest.to_string()).is_err(),
                "128 nested containers: serde_json would not read the sealed root back"
            );
            for options in [JsonOptions::default(), open_root()] {
                let refused = try_seal(&cipher, deepest, &options).await;
                assertions::refused_by_term(
                    &refused,
                    |e| matches!(e, TermError::JsonTooDeep),
                    &format!("an empty container 127 levels down under {options:?}"),
                );
            }
        }
    }
}

/// A document nested far deeper than the walk takes, and far deeper than
/// any stack can recurse through. The walk refuses it at the 128th level.
/// The document is then wiped without recursion. So each call
/// returns its refusal: the test does not run out of stack. Each test runs
/// on a small stack of its own ([`common::on_a_small_stack`]).
mod given_a_document_nested_far_past_any_stack {
    use super::*;
    use common::{nested_arrays, on_a_small_stack, FAR_PAST_ANY_STACK};
    use stack_encrypt::target::{json_document, json_terms, Owned};

    #[test]
    fn a_json_plaintext_is_refused_as_too_deep() {
        on_a_small_stack(|| async {
            let cipher = stack_cipher().await;

            let refused: Result<JsonDocument, Error> =
                JsonPlaintext::from(nested_arrays(FAR_PAST_ANY_STACK))
                    .encrypt_into_with_context(&cipher.default_keyset(), context())
                    .await;

            assert!(
                matches!(refused, Err(Error::Term(TermError::JsonTooDeep))),
                "the document should be refused as too deep, got: {refused:?}"
            );
        });
    }

    #[test]
    fn an_owned_document_is_refused_as_too_deep() {
        on_a_small_stack(|| async {
            let cipher = stack_cipher().await;

            let refused = cipher
                .default_keyset()
                .run(
                    json_document::<_, Owned>(JsonOptions::default()),
                    nested_arrays(FAR_PAST_ANY_STACK),
                    context(),
                )
                .await;

            assert!(
                matches!(refused, Err(Error::Term(TermError::JsonTooDeep))),
                "the document should be refused as too deep, got: {refused:?}"
            );
        });
    }

    #[test]
    fn the_terms_of_an_owned_document_are_refused_as_too_deep() {
        on_a_small_stack(|| async {
            let cipher = stack_cipher().await;

            let refused = cipher
                .default_keyset()
                .run(
                    json_terms::<_, Owned>(JsonOptions::default()),
                    nested_arrays(FAR_PAST_ANY_STACK),
                    context(),
                )
                .await
                .map(drop);

            assert!(
                matches!(refused, Err(Error::Term(TermError::JsonTooDeep))),
                "the terms should be refused as too deep, got: {refused:?}"
            );
        });
    }
}

/// A keyset that no call has loaded. The walk of a document needs no key.
/// So each refusal of the walk comes before the keyset is loaded and
/// before a data key is requested. The tests seal a document and derive its
/// terms.
mod given_a_keyset_that_no_call_has_loaded {
    use super::*;
    use common::CountingSource;
    use stack_encrypt::kms::IdentifiedBy;
    use stack_encrypt::target::{json_document, json_terms, Borrowed};
    use std::sync::atomic::Ordering;

    /// The errors of `value` under `options` on a new keyset: when it is
    /// sealed, and when its terms are derived. Neither call may load an
    /// index key or request a data key.
    async fn refused(value: &Value, options: &JsonOptions) -> [Option<Error>; 2] {
        let source = CountingSource::new();
        let loads = source.loads();
        let (generates, _) = source.counters();
        let cipher = StackCipher::builder().kms(source).init().await.unwrap();
        loads.store(0, Ordering::SeqCst);
        let keyset = cipher.keyset(IdentifiedBy::Uuid(uuid::Uuid::from_u128(7)));

        let sealed = keyset
            .run(
                json_document::<_, Borrowed>(options.clone()),
                value,
                context(),
            )
            .await
            .err();
        let terms = keyset
            .run(json_terms::<_, Borrowed>(options.clone()), value, context())
            .await
            .err();

        assert_eq!(
            (
                loads.load(Ordering::SeqCst),
                generates.load(Ordering::SeqCst)
            ),
            (0, 0),
            "no index key should be loaded, and no data key requested"
        );
        [sealed, terms]
    }

    #[tokio::test]
    async fn a_document_that_nests_too_deep_is_refused_before_any_key() {
        let too_deep = (0..128).fold(json!(1), |inner, _| json!([inner]));

        for refused in refused(&too_deep, &JsonOptions::default()).await {
            assert!(
                matches!(refused, Some(Error::Term(TermError::JsonTooDeep))),
                "the document should be refused as too deep, got: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_ordered_leaf_that_has_no_order_is_refused_before_any_key() {
        // U+0378 is not assigned in Unicode 16, so the text has no order.
        let unassigned = json!({"age": "\u{378}"});

        for refused in refused(&unassigned, &ordering(&["$.age"])).await {
            assert!(
                matches!(refused, Some(Error::Term(TermError::Normalize(_)))),
                "the ordered leaf should be refused, got: {refused:?}"
            );
        }
    }
}

// =============================================================================
// The stored form
// =============================================================================

mod given_the_fixture_document {
    use super::*;

    #[tokio::test]
    async fn stores_the_wire_form_the_sql_domain_checks() {
        let scenario = scenario().await;
        let cipher = &scenario.cipher;
        let doc = seal(cipher, &fixture()).await;
        let wire = serde_json::to_value(&doc).unwrap();
        let keys: Vec<&str> = wire
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["h", "q", "sv"], "the document's wire keys");
        // `q` is the document's own projection, written once: the needle a
        // `contains` of the whole document derives has the same pairs in the
        // same groups, and nothing else. Stored, its lists are shuffled; as
        // sets, which is how `jsonb @>` reads them, the two are one.
        #[cfg(feature = "dynamic")]
        {
            let needle = query::contains(&cipher.default_keyset(), &scenario.plan, &fixture())
                .await
                .unwrap();
            assert_eq!(
                as_set(&wire["q"]),
                as_set(&serde_json::to_value(&needle).unwrap()),
                "`q` is the needle a `contains` of the whole document derives"
            );
        }
        assert!(
            serde_json::from_value::<JsonDocument>(json!({"h": wire["h"], "sv": wire["sv"]})).is_err(),
            "a document without `q` is not a document: the projection is the only place the value selectors live"
        );
        let back: JsonDocument = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            wire,
            "`q` round-trips as stored"
        );
        assert_eq!(
            serde_json::to_value(back.selector_set()).unwrap(),
            wire["q"],
            "the projection read back is the stored one"
        );
        for (j, entry) in wire["sv"].as_array().unwrap().iter().enumerate() {
            let entry = entry.as_object().unwrap();
            for key in entry.keys() {
                assert!(
                    ["s", "c", "x", "p", "op"].contains(&key.as_str()),
                    "entry {j} carries an unknown key {key}"
                );
            }
            assert!(entry.contains_key("x"), "entry {j} carries its self tag");
            for (tag, chars, bytes) in [("s", 24, 16), ("x", 12, 8), ("p", 12, 8)] {
                if let Some(text) = entry.get(tag) {
                    assert_eq!(
                        text.as_str().unwrap().len(),
                        chars,
                        "entry {j}'s {tag} is {bytes} bytes of padded base64"
                    );
                }
            }
            let c = entry["c"].as_str().unwrap();
            assert!(
                c.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\'),
                "entry {j}'s c is base85 in an alphabet a JSON string carries unescaped: {c:?}"
            );
        }
        let back: JsonDocument = serde_json::from_value(wire).unwrap();
        assert_eq!(back, doc, "the wire form reads back to the document");
    }

    #[tokio::test]
    async fn places_the_chain_fields_where_the_design_says() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let entries = doc.entries();
        assert_eq!(entries.len(), 10, "one entry per node of the fixture");
        assert!(
            entries[0].parent_tag().is_none(),
            "the root, at slot 0, has no parent tag"
        );
        let heads = slots_of(&cipher, &doc, &["$.hello", "$.nested", "$.number"]).await;
        for j in &heads {
            assert!(
                entries[*j].parent_tag().is_none(),
                "a head has no parent tag under the sealed root"
            );
        }
        let below = slots_of(
            &cipher,
            &doc,
            &[
                "$.nested.deep",
                "$.nested.list",
                "$.nested.list[0]",
                "$.nested.list[0].x",
                "$.nested.list[1]",
                "$.nested.list[1].x",
            ],
        )
        .await;
        for j in &below {
            assert!(
                entries[*j].parent_tag().is_some(),
                "entry {j} below a head carries a parent tag"
            );
        }
        // Every entry carries a self tag, the root and the heads included, and
        // every one is distinct, so its presence marks nothing.
        let selves: std::collections::HashSet<_> = entries.iter().map(|e| *e.self_tag()).collect();
        assert_eq!(
            selves.len(),
            entries.len(),
            "one distinct self tag per entry"
        );
        // Every parent tag is distinct: siblings are not linkable at rest.
        let tags: std::collections::HashSet<_> = below
            .iter()
            .map(|j| *entries[*j].parent_tag().unwrap())
            .collect();
        assert_eq!(tags.len(), 6, "every parent tag is distinct");
        // The projection groups the two list elements: each is a nested group
        // holding its own pair and its `x`.
        let q = serde_json::to_value(doc.selector_set()).unwrap();
        assert_eq!(
            q["el"].as_array().unwrap().len(),
            2,
            "one group per list element"
        );
        assert_eq!(
            q["el"][0]["sv"].as_array().unwrap().len(),
            2,
            "an element's group holds its own pair and its x"
        );
        assert_eq!(
            q["sv"].as_array().unwrap().len(),
            6,
            "$, hello, nested, deep, list, number"
        );
        assert!(
            entries.iter().all(|e| e.ordering_term().is_none()),
            "no path is ordered by default, so no entry carries a term"
        );
    }

    /// Equal values at one path share selectors but not ciphertexts; the
    /// value selectors, in the projection, tell equal values from different.
    #[tokio::test]
    async fn gives_equal_values_at_one_path_one_value_selector_and_two_ciphertexts() {
        let Scenario { cipher, .. } = scenario().await;
        // The value selectors of the elements: the pairs of `q` at the
        // elements' path, in their stored (shuffled) order.
        let element_vs = |doc: &JsonDocument| -> Vec<String> {
            let s = base64(doc.entries()[1].selector());
            let q = serde_json::to_value(doc.selector_set()).unwrap();
            q["sv"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|pair| pair["s"] == json!(s))
                .map(|pair| pair["vs"].as_str().unwrap().to_owned())
                .collect()
        };
        let same = seal(&cipher, &json!([1, 1])).await;
        let (a, b) = (
            &same.entries()[at(&cipher, &same, "$[0]").await],
            &same.entries()[at(&cipher, &same, "$[1]").await],
        );
        assert_eq!(a.selector(), b.selector(), "two elements share a path");
        let same_vs = element_vs(&same);
        assert_eq!(same_vs.len(), 2, "one pair per element");
        assert_eq!(
            same_vs[0], same_vs[1],
            "equal values at one path share a value selector"
        );
        assert_ne!(
            a.ciphertext(),
            b.ciphertext(),
            "equal values do not share a ciphertext"
        );
        let different = seal(&cipher, &json!([1, 2])).await;
        let (one, two) = (
            &different.entries()[at(&cipher, &different, "$[0]").await],
            &different.entries()[at(&cipher, &different, "$[1]").await],
        );
        assert_eq!(one.selector(), two.selector(), "one path");
        let different_vs = element_vs(&different);
        assert_ne!(
            different_vs[0], different_vs[1],
            "different values at one path have different value selectors"
        );
        assert!(
            different_vs.contains(&same_vs[0]),
            "the value selector names the value at its path, in any document"
        );
    }

    #[tokio::test]
    async fn chains_the_top_level_fields_from_an_open_root() {
        let Scenario { cipher, .. } = scenario().await;
        let open_doc = seal_with(&cipher, &fixture(), &open_root()).await;
        let hello = at_with(&cipher, &open_doc, "$.hello", open_root()).await;
        assert!(
            open_doc.entries()[hello].parent_tag().is_some(),
            "without the sealed root, the top-level fields chain from the root"
        );
    }

    #[tokio::test]
    async fn derives_the_stored_selector_from_a_path_folding_positions_into_the_wildcard() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let keyset = cipher.default_keyset();
        let selector = |path: &str| {
            let path = JsonPath::parse(path).unwrap();
            keyset.json_selector(&path, nonempty!("users").with("profile"))
        };
        for (path, node) in [
            ("$.nested.deep", "$.nested.deep"),
            ("$.nested.list[*].x", "$.nested.list[0].x"),
            ("$.nested.list[1].x", "$.nested.list[1].x"),
            ("$.nested.list[1].x", "$.nested.list[0].x"),
            ("$", "$"),
        ] {
            let j = at(&cipher, &doc, node).await;
            assert_eq!(
                selector(path).await.unwrap().as_bytes(),
                doc.entries()[j].selector(),
                "{path} derives {node}'s stored selector"
            );
        }
        assert_ne!(
            selector("$.hello").await.unwrap().as_bytes(),
            keyset
                .json_selector(
                    &JsonPath::parse("$.hello").unwrap(),
                    nonempty!("users").with("bio")
                )
                .await
                .unwrap()
                .as_bytes(),
            "a selector is bound to its column"
        );
    }

    /// No token is stored: every tag in the document is a self tag or a
    /// parent tag, salted by the document, and no tag, nor a selector, is a
    /// token or a prefix of one.
    #[tokio::test]
    async fn stores_no_token() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let nested = subtree_key(&cipher, "$.nested", JsonOptions::default())
            .await
            .unwrap();
        let mut tokens = nested.token_bytes();
        let mut frontier = nested.token_bytes();
        while let Some(token) = frontier.pop() {
            assert!(
                tokens.len() <= doc.entries().len(),
                "the chain is a tree: no token is reached twice"
            );
            for (_, _, child) in eql_simulator::json_tree_children(&doc, &token) {
                let child = child.expect("every child of a sealed node takes a rule");
                tokens.push(child);
                frontier.push(child);
            }
        }
        assert_eq!(tokens.len(), 7, "nested and its six descendants");
        for (j, entry) in doc.entries().iter().enumerate() {
            for tag in std::iter::once(entry.self_tag()).chain(entry.parent_tag()) {
                assert!(
                    !tokens.iter().any(|t| t.starts_with(tag)),
                    "entry {j}'s stored tag is not a prefix of a token"
                );
            }
            assert!(
                !tokens.contains(entry.selector()),
                "entry {j}'s selector is not a token"
            );
        }
        assert_eq!(
            nested.tokens(),
            [base64(&nested.token_bytes()[0])],
            "a token's text form is its padded base64"
        );
    }
}

mod given_ordered_paths {
    use super::*;

    /// Which entries carry an ordering term.
    fn with_term(doc: &JsonDocument) -> Vec<usize> {
        doc.entries()
            .iter()
            .enumerate()
            .filter(|(_, e)| e.ordering_term().is_some())
            .map(|(j, _)| j)
            .collect()
    }

    /// An ordering term sits on a number or string leaf at an ordered path
    /// and nowhere else: a wildcard covers every element.
    #[tokio::test]
    async fn puts_a_term_only_on_a_number_or_string_leaf_at_an_ordered_path() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal_with(&cipher, &fixture(), &ordering(&["$.hello", "$.number"])).await;
        assert_eq!(
            with_term(&doc),
            slots_of(&cipher, &doc, &["$.hello", "$.number"]).await,
            "$.hello and $.number"
        );
        let wild = seal_with(&cipher, &fixture(), &ordering(&["$.nested.list[*].x"])).await;
        assert_eq!(
            with_term(&wild),
            slots_of(
                &cipher,
                &wild,
                &["$.nested.list[0].x", "$.nested.list[1].x"]
            )
            .await,
            "a wildcard covers every element"
        );
        // A container, a boolean or a null at an ordered path carries none.
        let kinds = seal_with(
            &cipher,
            &json!({"a": true, "b": null, "c": {"d": 1}, "e": [1, "x"]}),
            &ordering(&["$.a", "$.b", "$.c", "$.e", "$.e[*]"]),
        )
        .await;
        assert_eq!(
            with_term(&kinds),
            slots_of(&cipher, &kinds, &["$.e[0]", "$.e[1]"]).await,
            "only the number and the string"
        );
        let scalar = seal_with(&cipher, &json!(7), &ordering(&["$"])).await;
        assert_eq!(with_term(&scalar), [0], "the root scalar itself, at `$`");
        assertions::opens_to(&cipher, doc, &fixture(), "ordered at $.hello and $.number").await;
        assertions::opens_to(&cipher, wild, &fixture(), "ordered at a wildcard").await;
    }

    /// A position is refused, since `->` reads it as the wildcard and no
    /// ordering could reach the leaf it names; so is a text that is not a
    /// path.
    #[tokio::test]
    async fn refuses_a_position_or_a_text_that_is_not_a_path() {
        let Scenario { cipher, .. } = scenario().await;
        let position = JsonOptions::default().ordering(["$.nested.list[1].x"]);
        assert!(
            matches!(position, Err(TermError::JsonOrderingAtPosition)),
            "a position is refused as an ordered path: {position:?}"
        );
        let not_a_path = JsonOptions::default().ordering(["nested"]);
        assert!(
            matches!(not_a_path, Err(TermError::JsonPath(_))),
            "a text that is not a path is refused: {not_a_path:?}"
        );
        // Set on the field, which `ordering` guards, a position refuses the
        // seal rather than put a term no ordering reaches on one element.
        let mut positional = JsonOptions::default();
        let _ = positional
            .ordered
            .insert(JsonPath::parse("$.nested.list[1].x").unwrap());
        let refused = try_seal(&cipher, &fixture(), &positional).await;
        assertions::refused_by_term(
            &refused,
            |e| matches!(e, TermError::JsonOrderingAtPosition),
            "a position set on the field refuses the seal",
        );
    }

    /// A document sealed with ordered paths opens as any other does, one
    /// document or a batch.
    #[tokio::test]
    async fn opens_what_it_wrote_one_document_or_a_batch() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal_with(&cipher, &fixture(), &ordered()).await;
        let back = open(&cipher, doc.clone()).await.unwrap();
        assert_eq!(back, fixture(), "one document");
        let docs: Vec<Value> = Vec::<JsonPlaintext>::decrypt_from_with_context(
            vec![doc.clone(), doc],
            &cipher,
            aead(),
        )
        .await
        .unwrap()
        .into_iter()
        .map(held)
        .collect();
        assert_eq!(docs, [fixture(), fixture()], "a batch");
    }
}

// =============================================================================
// The token chain
// =============================================================================

mod given_a_subtree_key {
    use super::*;

    #[tokio::test]
    async fn finds_exactly_its_node_from_the_path_alone() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let key = subtree_key(&cipher, "$.nested", JsonOptions::default())
            .await
            .unwrap();
        assert_eq!(
            key.tokens().len(),
            1,
            "a path with no wildcard sends one token"
        );
        assert!(key.probes().is_empty(), "and no probe");
        assert_eq!(
            key.path(),
            &JsonPath::parse("$.nested").unwrap(),
            "the key carries the path it was derived from"
        );
        let under = eql_simulator::json_tree_subtree(&doc, &key.token_bytes());
        let mut expected = Vec::new();
        for (path, d) in [
            ("$.nested", 0),
            ("$.nested.deep", 1),
            ("$.nested.list", 1),
            ("$.nested.list[0]", 2),
            ("$.nested.list[0].x", 3),
            ("$.nested.list[1]", 2),
            ("$.nested.list[1].x", 3),
        ] {
            expected.push((at(&cipher, &doc, path).await, d));
        }
        assert_eq!(
            under.first().map(|(j, _, d)| (*j, *d)),
            Some(expected[0]),
            "nested itself first"
        );
        let mut found: Vec<(usize, u32)> = under.iter().map(|(j, _, d)| (*j, *d)).collect();
        found.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            found, expected,
            "nested, deep, list, both elements and both leaves, each at its depth below $.nested"
        );
        assert!(
            eql_simulator::json_tree_subtree(&doc, &[[7; 16]]).is_empty(),
            "a wrong token finds nothing"
        );
    }

    /// Below a head the client derives every token itself: a member's from
    /// its parent's and its selector, an element's with its index too. The
    /// read of the second element sends that element's token, and nothing
    /// that covers the list or nested.
    #[tokio::test]
    async fn derives_every_token_below_its_head() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let key = subtree_key(&cipher, "$.nested", JsonOptions::default())
            .await
            .unwrap();
        let deeper = subtree_key(&cipher, "$.nested.list[1]", JsonOptions::default())
            .await
            .unwrap();
        assert_eq!(deeper.tokens().len(), 1, "one token");
        assert_ne!(deeper.token_bytes(), key.token_bytes(), "not nested's");
        assert_eq!(
            subtree_ordinals(&doc, &deeper.token_bytes()),
            [
                at(&cipher, &doc, "$.nested.list[1]").await,
                at(&cipher, &doc, "$.nested.list[1].x").await
            ],
            "the second element and its x"
        );
        let list_at = at(&cipher, &doc, "$.nested.list").await;
        let list = subtree_key(&cipher, "$.nested.list", JsonOptions::default())
            .await
            .unwrap();
        let (_, entry, list_token) = eql_simulator::json_tree_children(&doc, &key.token_bytes()[0])
            .into_iter()
            .find(|(j, _, _)| *j == list_at)
            .expect("the list is a child of nested");
        assert_eq!(
            list_token,
            Some(list.token_bytes()[0]),
            "the server derives the token the client sends"
        );
        assert_eq!(
            eql_simulator::find_by_token(&doc, &list.token_bytes()[0]).map(|(j, _)| j),
            Some(list_at),
            "the list's token finds the list"
        );
        assert_eq!(entry.selector(), doc.entries()[list_at].selector());
        let children: Vec<usize> = eql_simulator::json_tree_children(&doc, &list.token_bytes()[0])
            .iter()
            .map(|(j, _, _)| *j)
            .collect();
        assert_eq!(
            children,
            [
                at(&cipher, &doc, "$.nested.list[0]").await,
                at(&cipher, &doc, "$.nested.list[1]").await
            ],
            "the children of a node, by ordinal: the list's two elements"
        );
        assert!(
            eql_simulator::json_tree_children(&doc, &[7; 16]).is_empty(),
            "no node, no children"
        );
    }

    /// `$` is a read under either root. Under the sealed root its token
    /// finds the root entry and nothing beneath it, since nothing chains
    /// from it; under an open root it covers every node, and positions
    /// derive below it.
    #[tokio::test]
    async fn reads_the_root_under_either_option() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let sealed_root = subtree_key(&cipher, "$", JsonOptions::default())
            .await
            .unwrap();
        assert_eq!(
            eql_simulator::json_tree_subtree(&doc, &sealed_root.token_bytes())
                .iter()
                .map(|(j, _, d)| (*j, *d))
                .collect::<Vec<_>>(),
            [(0, 0)],
            "the sealed root alone"
        );
        let open_doc = seal_with(&cipher, &fixture(), &open_root()).await;
        let root = subtree_key(&cipher, "$", open_root()).await.unwrap();
        assert_eq!(
            eql_simulator::json_tree_subtree(&open_doc, &root.token_bytes()).len(),
            10,
            "the root and every entry beneath it"
        );
        let array_doc = seal_with(&cipher, &json!([[1, 2], [3]]), &open_root()).await;
        let second_row = subtree_key(&cipher, "$[1]", open_root()).await.unwrap();
        assert_eq!(
            subtree_ordinals(&array_doc, &second_row.token_bytes()),
            [
                at_with(&cipher, &array_doc, "$[1]", open_root()).await,
                at_with(&cipher, &array_doc, "$[1][0]", open_root()).await
            ],
            "the second row and its element"
        );
    }
}

mod given_a_position {
    use super::*;

    /// A position names an array element and nothing else. A column's rows
    /// need not agree on a node's kind, so a token derived for `$.a[0]` must
    /// not find a member of a row whose `$.a` is an object, the member named
    /// `"0"` included: `jsonb` has no node at `{a,0}` there under a strict
    /// path, and neither does the index. A member's token and an element's
    /// are different hashes, so no entry there carries the element's self
    /// tag. The same holds below a key step (`$.h.a[0]`).
    #[tokio::test]
    async fn reaches_no_object_member() {
        let Scenario { cipher, .. } = scenario().await;
        for path in ["$.a[0]", "$.h.a[0]"] {
            let first = subtree_key(&cipher, path, JsonOptions::default())
                .await
                .unwrap();
            let array = seal(&cipher, &json!({"a": [{"x": 2}], "h": {"a": [{"x": 2}]}})).await;
            let found = subtree_ordinals(&array, &first.token_bytes());
            assert_eq!(
                found,
                [
                    at(&cipher, &array, path).await,
                    at(&cipher, &array, &format!("{path}.x")).await
                ],
                "{path}: the element and its x"
            );
            for object in [
                json!({"a": {"k": {"x": 1}}, "h": {"a": {"k": {"x": 1}}}}),
                json!({"a": {"k": [1, 2]}, "h": {"a": {"k": [1, 2]}}}),
                json!({"a": {"0": {"x": 1}}, "h": {"a": {"0": {"x": 1}}}}),
            ] {
                let doc = seal(&cipher, &object).await;
                assert!(
                    eql_simulator::json_tree_subtree(&doc, &first.token_bytes()).is_empty(),
                    "{path} in {object}: an object member is not an element"
                );
            }
        }
    }
}

// =============================================================================
// Extraction
// =============================================================================

mod given_an_extracted_node {
    use super::*;

    #[tokio::test]
    async fn opens_to_its_scalar_and_a_walked_subtree_to_its_value() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let scalar = |path: &'static str| {
            let cipher = &cipher;
            let doc = &doc;
            async move {
                let node = eql_simulator::entry_row(doc, at(cipher, doc, path).await).unwrap();
                open_extracted(cipher, extracted(cipher, path, node).await).await
            }
        };
        assert_eq!(
            scalar("$.hello").await.unwrap(),
            json!("world-1"),
            "$.hello opens to its scalar"
        );
        assert_eq!(
            scalar("$.nested.list[0].x").await.unwrap(),
            json!(1),
            "[0].x opens to its scalar"
        );
        assert_eq!(
            scalar("$").await.unwrap(),
            fixture(),
            "the sealed root is the document"
        );
        assertions::refused_as_not_a_leaf(
            &scalar("$.nested").await,
            "a container is sealed over its children's tags and does not open alone",
        );

        let key = subtree_key(&cipher, "$.nested", JsonOptions::default())
            .await
            .unwrap();
        let rows = read_rows(&doc, &key);
        let nested = open_one(&cipher, key.open(rows.clone())).await.unwrap();
        assert_eq!(
            nested,
            fixture()["nested"],
            "the walk under $.nested opens to its value"
        );
        let forest = open_list(&cipher, key.open(rows)).await.unwrap();
        assert_eq!(
            forest,
            vec![fixture()["nested"].clone()],
            "as a list, one value: the node at the path"
        );

        // The list, below nested: its own token finds it and its subtree.
        let list = subtree_key(&cipher, "$.nested.list", JsonOptions::default())
            .await
            .unwrap();
        let rows = read_rows(&doc, &list);
        let elements = open_one(&cipher, list.open(rows)).await.unwrap();
        assert_eq!(
            elements,
            json!([{"x": 1}, {"x": 2}]),
            "the walk to the list opens to the list"
        );
    }

    /// An extracted node round-trips through its wire form with the
    /// envelope fields the SQL grafts beside it.
    #[tokio::test]
    async fn round_trips_with_the_envelope_the_sql_grafts() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let x = at(&cipher, &doc, "$.nested.list[0].x").await;
        let mut wire = serde_json::to_value(eql_simulator::entry_row(&doc, x).unwrap()).unwrap();
        wire["i"] = json!({"t": "users", "c": "profile"});
        wire["v"] = json!(4);
        let back: JsonNode = serde_json::from_value(wire).unwrap();
        assert_eq!(back.slot(), x as u64, "the node keeps its slot");
        assert_eq!(
            open_extracted(
                &cipher,
                extracted(&cipher, "$.nested.list[*].x", back).await
            )
            .await
            .unwrap(),
            json!(1),
            "the grafted node opens to its scalar"
        );
    }

    /// The walk reports each row's depth below where it started, in `d`; an
    /// extracted node carries none.
    #[tokio::test]
    async fn carries_no_depth_until_a_walk_gives_it_one() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        assert_eq!(
            eql_simulator::entry_row(&doc, 6).unwrap().depth(),
            None,
            "an extracted node has no depth"
        );
        let mut wire = serde_json::to_value(eql_simulator::entry_row(&doc, 6).unwrap()).unwrap();
        assert!(
            wire.get("d").is_none(),
            "an extracted node writes no `d`: {wire}"
        );
        wire["d"] = json!(3);
        let walked: JsonNode = serde_json::from_value(wire).unwrap();
        assert_eq!(walked.depth(), Some(3), "a walked row reads its depth");
        assert_eq!(
            serde_json::to_value(&walked).unwrap()["d"],
            json!(3),
            "a walked row writes its depth back"
        );
    }
}

mod given_wildcard_rows {
    use super::*;

    /// A wildcard read's rows hold each element it reaches below the bound,
    /// each at depth 0 with everything beneath it. As a list they open to
    /// one value per element; as one value they refuse, unless exactly one
    /// element is there. A probe that finds an element fails the read with
    /// the bound.
    #[tokio::test]
    async fn open_to_one_value_per_element_or_fail_with_the_bound() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let xs = subtree_key(&cipher, "$.nested.list[*].x", JsonOptions::default())
            .await
            .unwrap();
        assert_eq!(xs.tokens().len(), 65, "64 positions and the probe");
        assert_eq!(xs.probes(), [64]);
        let rows = read_rows(&doc, &xs);
        assert_eq!(rows.len(), 2, "both x");
        let values = open_list(&cipher, xs.open(rows.clone())).await.unwrap();
        assert_eq!(values, vec![json!(1), json!(2)], "one value per element");
        assertions::refused_as_opened_type(
            &open_one(&cipher, xs.open(rows)).await,
            Some("one node at the walked path"),
            "two elements are not one value",
        );
        // At a bound of 1, the second element is the probe's: the read fails
        // rather than return the first x alone, as a list and as one value.
        let one = cipher
            .default_keyset()
            .json_subtree_key_with_bound(
                &JsonPath::parse("$.nested.list[*].x").unwrap(),
                &JsonOptions::default(),
                1,
                nonempty!("users").with("profile"),
            )
            .await
            .unwrap();
        assert_eq!(one.tokens().len(), 2, "one position and the probe");
        let rows = read_rows(&doc, &one);
        assert_eq!(
            rows.len(),
            3,
            "the first x, and the second element with its x"
        );
        for opened in [
            open_list(&cipher, one.open(rows.clone())).await.map(|_| ()),
            open_option(&cipher, one.open(rows.clone()))
                .await
                .map(|_| ()),
        ] {
            assert!(
                matches!(opened, Err(Error::JsonWildcardTruncated { bound: 1 })),
                "{opened:?}"
            );
        }
        // At a bound of 2, exactly as long: no probe finds anything.
        let two = cipher
            .default_keyset()
            .json_subtree_key_with_bound(
                &JsonPath::parse("$.nested.list[*].x").unwrap(),
                &JsonOptions::default(),
                2,
                nonempty!("users").with("profile"),
            )
            .await
            .unwrap();
        let values = open_list(&cipher, two.open(read_rows(&doc, &two)))
            .await
            .unwrap();
        assert_eq!(
            values,
            vec![json!(1), json!(2)],
            "an array as long as the bound"
        );
    }
}

mod given_a_derived_record {
    use super::*;

    /// A document, an extracted node and a walked subtree are each the one
    /// recoverable field of a derived record: each opens through
    /// `DecryptField`, as a record holding one would.
    #[tokio::test]
    async fn opens_each_stored_form_as_its_field() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let hello = at(&cipher, &doc, "$.hello").await;
        let node = extracted(
            &cipher,
            "$.hello",
            eql_simulator::entry_row(&doc, hello).unwrap(),
        )
        .await;
        let list = subtree_key(&cipher, "$.nested.list", JsonOptions::default())
            .await
            .unwrap();
        let rows = read_rows(&doc, &list);
        let subtree = list.open(rows.clone());
        assert_eq!(
            subtree.nodes(),
            rows.as_slice(),
            "a subtree holds the rows it was opened with"
        );
        assert_eq!(
            subtree.nodes().len(),
            5,
            "the list, both elements and both leaves"
        );

        let opening: Option<Decryption<JsonPlaintext, FakeDataKeySource>> =
            doc.decryption_field(aead());
        let opened = cipher
            .run_decryption(opening.expect("a document opens"))
            .await
            .unwrap();
        assert_eq!(opened.value(), &fixture(), "the document field");
        let opening: Option<Decryption<JsonPlaintext, FakeDataKeySource>> =
            node.decryption_field(aead());
        let opened = cipher
            .run_decryption(opening.expect("a node opens"))
            .await
            .unwrap();
        assert_eq!(opened.value(), &json!("world-1"), "the node field");
        let opening: Option<Decryption<JsonPlaintext, FakeDataKeySource>> =
            subtree.decryption_field(aead());
        let opened = cipher
            .run_decryption(opening.expect("a subtree opens"))
            .await
            .unwrap();
        assert_eq!(
            opened.value(),
            &json!([{"x": 1}, {"x": 2}]),
            "the subtree field"
        );
    }
}

mod given_a_fallback_root {
    use super::*;

    /// The document's root as a walk past its budget returns it: alone, at
    /// depth 0.
    fn fallback(doc: &JsonDocument) -> JsonNode {
        with_depth(doc, 0, 0)
    }

    /// Past its budget the server returns the sealed root alone, at depth
    /// 0, in place of the subtree: the rows open to the whole document and
    /// the key's path selects over it.
    #[tokio::test]
    async fn opens_at_the_keys_path() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let root = fallback(&doc);
        let rows = keyed(&cipher, "$.nested", vec![root.clone()]).await;
        assert!(
            rows.is_sealed_root(),
            "the root alone at d = 0 is the fallback"
        );
        assert_eq!(
            rows.path().to_string(),
            "$.nested",
            "the fallback carries the key's path"
        );
        let nested = open_one(&cipher, rows).await.unwrap();
        assert_eq!(nested, fixture()["nested"], "the value at the path");
        let xs = open_list(
            &cipher,
            keyed(&cipher, "$.nested.list[*].x", vec![root.clone()]).await,
        )
        .await
        .unwrap();
        assert_eq!(
            xs,
            vec![json!(1), json!(2)],
            "a wildcard path selects every node over the document"
        );
        let none = open_list(&cipher, keyed(&cipher, "$.missing[*]", vec![root]).await)
            .await
            .unwrap();
        assert!(
            none.is_empty(),
            "a path that reaches nothing is no subtree: {none:?}"
        );
    }

    /// A path that reaches nothing, or a wildcard that reaches two nodes
    /// where one value is asked for, is refused, and each refusal names
    /// what it expected.
    #[tokio::test]
    async fn refuses_one_value_where_the_path_reaches_none_or_two() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let root = fallback(&doc);
        for (path, expected) in [
            ("$.missing", "a node at the walked path"),
            ("$.nested.list[*].x", "one node at the walked path"),
        ] {
            let refused = open_one(&cipher, keyed(&cipher, path, vec![root.clone()]).await).await;
            assertions::refused_as_opened_type(&refused, Some(expected), path);
        }
    }

    /// The same root at depth 1, or at depth 0 under an unsealed document,
    /// is a walk's row and not the fallback, and not a child of the walked
    /// node either: its selector is the root's. A fallback with no path
    /// cannot be built: the key is the only constructor.
    #[tokio::test]
    async fn is_only_the_sealed_root_alone_at_depth_zero() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let root = fallback(&doc);
        let rows = keyed(&cipher, "$.nested", vec![with_depth(&doc, 0, 1)]).await;
        assert!(
            !rows.is_sealed_root(),
            "the root at depth 1 is a walk's row"
        );
        assertions::refused_as_wrong_entry(
            &open_one(&cipher, rows).await,
            "the root at depth 1 is not a row of the walk",
        );
        let open_doc = seal_with(&cipher, &fixture(), &open_root()).await;
        assert!(
            !keyed(&cipher, "$.nested", vec![fallback(&open_doc)])
                .await
                .is_sealed_root(),
            "an unsealed root at depth 0 is not the fallback"
        );
        assert!(
            !keyed(&cipher, "$.nested", vec![]).await.is_sealed_root(),
            "no rows are not the fallback"
        );
        assert!(
            !keyed(&cipher, "$.nested", vec![root.clone(), root])
                .await
                .is_sealed_root(),
            "two roots are not the fallback"
        );
    }

    /// The sealed root a read fell back to opens to exactly what the walked
    /// rows open to, as a list, as an optional value and as one value, so a
    /// caller's result does not change shape when a document grows past the
    /// budget: the key's concrete paths and probes are evaluated over the
    /// whole document.
    #[tokio::test]
    async fn opens_to_what_the_walk_opens_to() {
        let document = json!({
            "list": [{"x": 1}, {"x": 2}],
            "obj": {"a": "constant", "b": [1, 2], "c": {"d": [true, null]}, "e": {}, "f": []},
            "hello": "world"
        });
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &document).await;
        let root = fallback(&doc);
        for text in [
            "$",
            "$.list",
            "$.obj",
            "$.hello",
            "$.list[1]",
            "$.obj.b",
            "$.obj.c.d",
            "$.obj.b[0]",
            "$.list[*].x",
            "$.list[1].x",
            "$.obj.c",
            "$.obj.e",
            "$.obj.f",
            "$.missing",
            "$.obj.c.d[*]",
            "$.list[*]",
            "$[*]",
            "$.obj.missing[*]",
        ] {
            let key = subtree_key(&cipher, text, JsonOptions::default())
                .await
                .unwrap();
            let walked = read_rows(&doc, &key);
            let fallen_back = key.open(vec![root.clone()]);
            assert!(fallen_back.is_sealed_root(), "{text}: the fallback");
            let as_walked = open_list(&cipher, key.open(walked.clone())).await.unwrap();
            let as_fallen = open_list(&cipher, fallen_back.clone()).await.unwrap();
            let expected: Vec<Value> = key.path().select(&document).into_iter().cloned().collect();
            assert_eq!(as_walked, expected, "{text}, walked, as a list");
            assert_eq!(as_fallen, expected, "{text}, fallen back, as a list");
            let one_walked = open_option(&cipher, key.open(walked)).await;
            let one_fallen = open_option(&cipher, fallen_back).await;
            match (one_walked, one_fallen) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{text}, as one value"),
                (Err(Error::OpenedType { .. }), Err(Error::OpenedType { .. })) => {
                    assert!(expected.len() > 1, "{text}: refused only for several nodes")
                }
                (a, b) => panic!("{text}: the walk opened to {a:?}, the fallback to {b:?}"),
            }
        }
    }
}

// =============================================================================
// Tamper evidence
// =============================================================================

mod given_rows_the_server_chose {
    use super::*;

    /// The rows of a walk come from the server, which can repeat an entry or
    /// pick which entries to return. Every entry is authentic: a repeated
    /// row is refused before any key is retrieved, and a line of containers
    /// that are not one subtree is refused by the cascade at the first of
    /// them, whose ciphertext commits to children the rows do not hold, so
    /// the open never recurses past a node that did not open.
    #[tokio::test]
    async fn refuses_a_repeated_row_or_a_line_of_containers() {
        let Scenario { cipher, .. } = scenario().await;
        let doc = seal(&cipher, &fixture()).await;
        let node = |j: usize| eql_simulator::entry_row(&doc, j).unwrap();
        let repeated = keyed(&cipher, "$.nested", vec![node(1), node(1)]).await;
        assertions::refused_as_wrong_entry(&open_list(&cipher, repeated).await, "a repeated row");

        // A wide document of one-member objects: its objects, returned as rows
        // with the last leaf after them, each take the next as their member,
        // and would nest 200 deep.
        let wide = Value::Object(
            (0..200)
                .map(|i| (format!("k{i:03}"), json!({"x": 1})))
                .collect(),
        );
        let doc = seal(&cipher, &wide).await;
        let mut containers = Vec::new();
        for i in 0..200 {
            containers.push(
                eql_simulator::entry_row(&doc, at(&cipher, &doc, &format!("$.k{i:03}")).await)
                    .unwrap(),
            );
        }
        containers
            .push(eql_simulator::entry_row(&doc, at(&cipher, &doc, "$.k199.x").await).unwrap());
        assert_eq!(containers.len(), 201, "200 objects and the last leaf");
        assertions::refused_as_tampered(
            &open_list(&cipher, keyed(&cipher, "$.k000", containers).await).await,
            "a line of 200 objects",
        );

        // The same through arrays: one outer array, then every key's inner
        // one-element array, each taken as the element of the one before it.
        let wide = Value::Object(
            (0..200)
                .map(|i| (format!("k{i:03}"), json!([[0]])))
                .collect(),
        );
        let doc = seal(&cipher, &wide).await;
        let mut arrays =
            vec![eql_simulator::entry_row(&doc, at(&cipher, &doc, "$.k000").await).unwrap()];
        for i in 0..200 {
            arrays.push(
                eql_simulator::entry_row(&doc, at(&cipher, &doc, &format!("$.k{i:03}[0]")).await)
                    .unwrap(),
            );
        }
        arrays
            .push(eql_simulator::entry_row(&doc, at(&cipher, &doc, "$.k199[0][0]").await).unwrap());
        assert_eq!(
            arrays.len(),
            202,
            "the outer array, 200 inner and the last leaf"
        );
        assertions::refused_as_tampered(
            &open_list(&cipher, keyed(&cipher, "$.k000", arrays).await).await,
            "a line of 202 arrays",
        );
    }
}

mod given_a_tampered_document {
    use super::*;

    #[tokio::test]
    async fn fails_to_open_a_moved_reordered_or_regrafted_entry() {
        let Scenario { cipher, .. } = scenario().await;
        let value = json!({"a": "x", "b": "y"});
        let doc = seal_with(&cipher, &value, &open_root()).await;
        let other = seal_with(&cipher, &value, &open_root()).await;
        let tamper = |mut wire: Value, f: &dyn Fn(&mut Vec<Value>)| {
            let sv = wire["sv"].as_array_mut().unwrap();
            f(sv);
            serde_json::from_value::<JsonDocument>(wire).unwrap()
        };
        let wire = serde_json::to_value(&doc).unwrap();
        let other_wire = serde_json::to_value(&other).unwrap();

        let reordered = tamper(wire.clone(), &|sv| sv.swap(1, 2));
        assertions::refused_as_tampered(&open(&cipher, reordered).await, "reordered");

        let regrafted = tamper(wire.clone(), &|sv| sv[1] = other_wire["sv"][1].clone());
        assertions::refused_as_tampered(
            &open(&cipher, regrafted).await,
            "regrafted from another document",
        );

        // The root's ciphertext commits to both members' tags.
        let truncated = tamper(wire.clone(), &|sv| {
            let _ = sv.pop();
        });
        assertions::refused_as_tampered(&open(&cipher, truncated).await, "truncated");

        let flipped = tamper(wire.clone(), &|sv| {
            let c = sv[1]["c"].as_str().unwrap().to_owned();
            let mut bytes = c.into_bytes();
            bytes[3] = if bytes[3] == b'A' { b'B' } else { b'A' };
            sv[1]["c"] = Value::String(String::from_utf8(bytes).unwrap());
        });
        assertions::refused_as_tampered(&open(&cipher, flipped).await, "a changed byte");

        let wrong_context = open_under(
            &cipher,
            doc,
            AeadContext::from(nonempty!("users").with("bio")),
        )
        .await;
        assertions::refused_as_tampered(&wrong_context, "another column");

        // A node lifted out of its document fails under another slot. Through
        // `->` the refusal cannot be told from a container's, so it is
        // `JsonNotALeaf`, which names both.
        let sealed = seal(&cipher, &value).await;
        let a = at(&cipher, &sealed, "$.a").await;
        let mut lifted =
            serde_json::to_value(eql_simulator::entry_row(&sealed, a).unwrap()).unwrap();
        lifted["j"] = json!(3 - a);
        let lifted: JsonNode = serde_json::from_value(lifted).unwrap();
        assertions::refused_as_not_a_leaf(
            &open_extracted(&cipher, extracted(&cipher, "$.a", lifted).await).await,
            "a node under another slot",
        );
    }
}

// =============================================================================
// Containment
// =============================================================================

mod given_the_containment_model {
    use super::*;

    /// The pinned answers of `jsonb-semantics.sql`, so the model is held to
    /// PostgreSQL and not only to itself.
    #[test]
    fn gives_postgresqls_pinned_answers() {
        let expect = [
            (r#"["a"]"#, r#""a""#, true),
            (r#""a""#, r#"["a"]"#, false),
            (r#"{"a":[1]}"#, r#"{"a":1}"#, false),
            (r#"{"a":1}"#, r#"{"a":[1]}"#, false),
            (r#"[1,[2]]"#, r#"[2]"#, false),
            (r#"[1,[2]]"#, r#"[[2]]"#, true),
            (r#"{"a":{"b":1}}"#, r#"{"a":{}}"#, true),
            (r#"{"a":{}}"#, r#"{"a":{"b":1}}"#, false),
            (r#"{"a":[1,2]}"#, r#"{"a":[]}"#, true),
            (r#"{"a":1}"#, r#"{}"#, true),
            (r#"[1]"#, r#"{}"#, false),
            (r#"[1]"#, r#"[]"#, true),
            (r#"[1,2]"#, r#"[1,1,1]"#, true),
            (
                r#"{"a":[{"x":1,"y":5},{"x":7,"y":2}]}"#,
                r#"{"a":[{"x":1,"y":2}]}"#,
                false,
            ),
            (
                r#"{"a":[{"x":1,"y":2,"z":3}]}"#,
                r#"{"a":[{"x":1,"y":2}]}"#,
                true,
            ),
            (r#"{"a":[{"x":1}]}"#, r#"{"a":[{"x":1},{"x":1}]}"#, true),
            (
                r#"{"a":[{"b":[{"x":1},{"y":2}]}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
                false,
            ),
            (
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
                true,
            ),
            (r#"{"a":[["x"]]}"#, r#"{"a":["x"]}"#, false),
            (r#""a""#, r#""a""#, true),
            (r#"2"#, r#"2.0"#, true),
            (r#"{"a":null}"#, r#"{"a":null}"#, true),
            (r#"[["a"]]"#, r#""a""#, false),
        ];
        for (stored, needle, answer) in expect {
            let (a, b): (Value, Value) = (
                serde_json::from_str(stored).unwrap(),
                serde_json::from_str(needle).unwrap(),
            );
            assert_eq!(pg_contains(&a, &b, true), answer, "{stored} @> {needle}");
        }
    }
}

#[cfg(feature = "dynamic")]
mod given_the_design_corpus {
    use super::*;

    /// The design's two corpora: `jsonb-semantics.sql` and
    /// `containment-oracle.sql`, as `(stored, needle)` pairs.
    fn corpus() -> Vec<(Value, Value)> {
        [
            (r#"["a"]"#, r#""a""#),
            (r#""a""#, r#"["a"]"#),
            (r#"{"a":[1]}"#, r#"{"a":1}"#),
            (r#"{"a":1}"#, r#"{"a":[1]}"#),
            (r#"[1,[2]]"#, r#"[2]"#),
            (r#"[1,[2]]"#, r#"[[2]]"#),
            (r#"{"a":{"b":1}}"#, r#"{"a":{}}"#),
            (r#"{"a":{}}"#, r#"{"a":{"b":1}}"#),
            (r#"{"a":[1,2]}"#, r#"{"a":[]}"#),
            (r#"{"a":1}"#, r#"{}"#),
            (r#"[1]"#, r#"{}"#),
            (r#"[1]"#, r#"[]"#),
            (r#"[1,2]"#, r#"[1,1,1]"#),
            (
                r#"{"a":[{"x":1,"y":5},{"x":7,"y":2}]}"#,
                r#"{"a":[{"x":1,"y":2}]}"#,
            ),
            (r#"{"a":[{"x":1,"y":2,"z":3}]}"#, r#"{"a":[{"x":1,"y":2}]}"#),
            (r#"{"a":[{"x":1}]}"#, r#"{"a":[{"x":1},{"x":1}]}"#),
            (
                r#"{"a":[{"b":[{"x":1},{"y":2}]}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
            ),
            (
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}]}]}"#,
            ),
            (r#"{"a":[["x"]]}"#, r#"{"a":["x"]}"#),
            (r#""a""#, r#""a""#),
            (r#"2"#, r#"2.0"#),
            (r#"{"a":null}"#, r#"{"a":null}"#),
            (r#"[["a"]]"#, r#""a""#),
            (
                r#"{"a":[{"b":[{"x":1,"y":2}],"c":3},{"b":[{"x":1,"y":9}],"c":4}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}],"c":4}]}"#,
            ),
            (
                r#"{"a":[{"b":[{"x":1,"y":2}],"c":3},{"b":[{"x":1,"y":9}],"c":4}]}"#,
                r#"{"a":[{"b":[{"x":1,"y":2}],"c":3}]}"#,
            ),
            (
                r#"{"a":[{"b":{"c":1,"d":2}},{"b":{"c":3,"d":2}}]}"#,
                r#"{"a":[{"b":{"c":1,"d":2}}]}"#,
            ),
            (
                r#"{"a":[{"b":{"c":1,"d":5}},{"b":{"c":3,"d":2}}]}"#,
                r#"{"a":[{"b":{"c":1,"d":2}}]}"#,
            ),
            (r#"{"a":[[1,2],[3,4]]}"#, r#"{"a":[[1,4]]}"#),
            (r#"{"a":[[1,2],[3,4]]}"#, r#"{"a":[[1,2]]}"#),
            (r#"{"a":[[1,2],[3,4]]}"#, r#"{"a":[[1],[4]]}"#),
            (r#"{"a":"2"}"#, r#"{"a":2}"#),
            (r#"{"a":2}"#, r#"{"a":2.0}"#),
            (r#"{"a":[{"x":1}]}"#, r#"{"a":[{}]}"#),
            (r#"{"a":[1]}"#, r#"{"a":[{}]}"#),
            (
                r#"{"a":[{"t":[{"u":1,"v":2}]},{"t":[{"u":1},{"v":2}]}]}"#,
                r#"{"a":[{"t":[{"u":1,"v":2}]}]}"#,
            ),
            (
                r#"{"a":[{"t":[{"u":1},{"v":2}]}]}"#,
                r#"{"a":[{"t":[{"u":1,"v":2}]}]}"#,
            ),
            (r#"{"a":[{}]}"#, r#"{"a":[{}]}"#),
            (r#"{"a":[[]]}"#, r#"{"a":[[]]}"#),
            (r#"{"a":[[]]}"#, r#"{"a":[{}]}"#),
            (r#"[{"a":1},{"b":2}]"#, r#"[{"a":1,"b":2}]"#),
            (r#"[{"a":1,"b":2}]"#, r#"[{"a":1},{"b":2}]"#),
            (r#"{"a":[true,false,null]}"#, r#"{"a":[null,true]}"#),
            (r#"{"a":[true]}"#, r#"{"a":[false]}"#),
            (r#"{"a":[{"x":[1,2]},{"x":[3]}]}"#, r#"{"a":[{"x":[2,3]}]}"#),
            (r#"{"a":[{"x":[1,2]},{"x":[3]}]}"#, r#"{"a":[{"x":[1,2]}]}"#),
        ]
        .iter()
        .map(|(a, b)| {
            (
                serde_json::from_str(a).unwrap(),
                serde_json::from_str(b).unwrap(),
            )
        })
        .collect()
    }

    /// A needle is sent in a random order of its own, drawn for each query:
    /// two needles for one value, under the operating system's entropy,
    /// carry their pairs in different orders and are equal as sets. Twelve
    /// top-level pairs, so the two orders agree with probability 1 / 12!.
    #[tokio::test]
    async fn sends_each_needle_in_an_order_of_its_own() {
        let Scenario { cipher, plan } = scenario().await;
        let keyset = cipher.default_keyset();
        let value: Value = (0..11)
            .map(|i| (format!("k{i}"), json!(i)))
            .collect::<Map<String, Value>>()
            .into();
        let one = query::contains(&keyset, &plan, &value).await.unwrap();
        let two = query::contains(&keyset, &plan, &value).await.unwrap();
        let (a, b) = (
            serde_json::to_value(&one).unwrap(),
            serde_json::to_value(&two).unwrap(),
        );
        assert_eq!(
            a["sv"].as_array().unwrap().len(),
            12,
            "the root and eleven members"
        );
        assert_ne!(a, b, "two orders");
        assert_eq!(as_set(&a), as_set(&b), "one set");
        assert_eq!(one, two, "equal as sets");
        let at = query::eq_at(&keyset, &plan, "$.k3", &json!(3))
            .await
            .unwrap();
        let doc = seal(&cipher, &value).await;
        assert!(one.matches(doc.selector_set()) && two.matches(doc.selector_set()));
        assert!(at.matches(doc.selector_set()), "an equality needle too");
    }

    /// Every pair of the corpus, both ways round: `@>` over the projections
    /// is `jsonb @>`, and `<@` is `jsonb <@` but for a stored root scalar in
    /// a needle root array.
    #[tokio::test]
    async fn answers_containment_both_ways_as_jsonb_does() {
        let Scenario { cipher, plan } = scenario().await;
        let keyset = cipher.default_keyset();
        for (stored, needle) in corpus() {
            let doc = seal(&cipher, &stored).await;
            let contains = query::contains(&keyset, &plan, &needle).await.unwrap();
            let contained_by = query::contained_by(&keyset, &plan, &needle).await.unwrap();
            assertions::contains_as_jsonb(&contains, &doc, &stored, &needle);
            assertions::is_contained_by_as_jsonb(&contained_by, &doc, &stored, &needle);
        }
    }
}

mod given_generated_documents {
    //! The containment property over documents and needles proptest
    //! generates. A case is one stored document and one needle: a random
    //! value, the document itself or a pruning of it (which it contains by
    //! construction), or such a pruning with one edit. A failure shrinks to a small
    //! document and needle, and proptest appends its seed to
    //! `proptest-regressions/json_index.txt` in this crate, which every
    //! later run replays first. The strategies mirror the EQL live oracle's
    //! (`packages/eql/tests/encryption/tests/json_tree/generated.rs`), which
    //! sits in another Cargo workspace.
    //!
    //! The two properties derive their queries through the data plan, so
    //! they are behind the `dynamic` feature. Without it the cases and the
    //! needle strategies are compiled and not run.
    #![cfg_attr(not(feature = "dynamic"), allow(dead_code))]

    use std::fmt;

    use proptest::collection::vec as vec_of;
    use proptest::prelude::*;
    use proptest::sample::{select, Index};
    use proptest::strategy::ValueTree;
    #[cfg(feature = "dynamic")]
    use proptest::test_runner::TestCaseError;
    use proptest::test_runner::{
        Config, FileFailurePersistence, RngAlgorithm, RngSeed, TestRunner,
    };

    use super::*;

    /// The seed the run uses when `PROPTEST_RNG_SEED` is unset. Fixed, so
    /// every run checks the same cases.
    const DEFAULT_SEED: u64 = 1336;

    /// The cases a run checks when `PROPTEST_CASES` is unset.
    const DEFAULT_CASES: u32 = 512;

    /// Where proptest records a failing case's seed: `Direct`, with the
    /// crate's own path, rather than resolving `file!()` from the working
    /// directory.
    const REGRESSIONS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proptest-regressions/json_index.txt"
    );

    /// Numbers, several of them one value to `jsonb` in different
    /// representations: `1`, `1.0` and `1e0`; `100` and `1e2`; `0`, `0.0`
    /// and `-0.0`; `0.5` and `5e-1`.
    const NUMBERS: &[&str] = &[
        "0",
        "0.0",
        "-0.0",
        "1",
        "1.0",
        "1e0",
        "2",
        "2.00",
        "-1",
        "-1.0",
        "10",
        "1e1",
        "100",
        "1e2",
        "0.5",
        "5e-1",
        "1.5",
        "123456789012",
        "1e20",
    ];

    /// Strings, some spelled like a number, a boolean or null.
    const STRINGS: &[&str] = &["x", "y", "", "1", "1.0", "2", "true", "null", "a b", "ü"];

    /// Object keys: few, so they repeat across levels and siblings.
    const KEYS: &[&str] = &["a", "b", "c", "x", "1", ""];

    /// proptest's defaults, which read `PROPTEST_CASES` and
    /// `PROPTEST_RNG_SEED`, with this suite's own default for each one left
    /// unset.
    pub(super) fn config() -> Config {
        let mut config = Config::default();
        if std::env::var_os("PROPTEST_CASES").is_none() {
            config.cases = DEFAULT_CASES;
        }
        if config.rng_seed == RngSeed::Random {
            config.rng_seed = RngSeed::Fixed(DEFAULT_SEED);
        }
        config.rng_algorithm = RngAlgorithm::ChaCha;
        config.failure_persistence = Some(Box::new(FileFailurePersistence::Direct(REGRESSIONS)));
        config
    }

    /// One edit that turns a contained needle into a near miss. `at` picks
    /// the node, in document order; an edit that does not fit the node's
    /// kind changes its kind instead.
    #[derive(Clone, Debug)]
    enum Edit {
        Leaf {
            at: Index,
            to: Value,
        },
        Key {
            at: Index,
            key: String,
            value: Value,
        },
        Element {
            at: Index,
            value: Value,
        },
        Kind {
            at: Index,
        },
    }

    /// A needle as proptest draws it. `keep` says, one member or element at
    /// a time in document order, what a pruning keeps; once it runs out,
    /// nothing more is kept, so shrinking it makes the needle smaller.
    #[derive(Clone, Debug)]
    enum NeedleSpec {
        Random(Value),
        /// The stored document itself, which contains itself.
        Itself,
        Pruned {
            keep: Vec<bool>,
            at: Option<Index>,
        },
        NearMiss {
            keep: Vec<bool>,
            edit: Edit,
        },
    }

    /// One generated case: a stored document and a needle derived from it.
    #[derive(Clone)]
    struct Case {
        stored: Value,
        needle: NeedleSpec,
    }

    impl Case {
        /// The needle as a value, and whether the stored document contains
        /// it by construction.
        fn needle(&self) -> (Value, bool) {
            match &self.needle {
                NeedleSpec::Random(value) => (value.clone(), false),
                NeedleSpec::Itself => (self.stored.clone(), true),
                NeedleSpec::Pruned { keep, at } => {
                    let pointer = at
                        .as_ref()
                        .map_or_else(String::new, |at| at.get(&pointers(&self.stored)).clone());
                    let node = self.stored.pointer(&pointer).unwrap();
                    (prune(node, &mut keep.iter()), pointer.is_empty())
                }
                NeedleSpec::NearMiss { keep, edit } => {
                    let mut value = prune(&self.stored, &mut keep.iter());
                    apply(edit, &mut value);
                    (value, false)
                }
            }
        }
    }

    /// Printed as JSON: what proptest shows for the minimal failing case.
    impl fmt::Debug for Case {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (needle, _) = self.needle();
            write!(
                f,
                "stored {}, needle {needle} ({:?})",
                self.stored, self.needle
            )
        }
    }

    fn prune(v: &Value, keep: &mut std::slice::Iter<'_, bool>) -> Value {
        match v {
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, member) in map {
                    if keep.next().copied().unwrap_or(false) {
                        let _ = out.insert(key.clone(), prune(member, keep));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                let mut out = Vec::new();
                for item in items {
                    if keep.next().copied().unwrap_or(false) {
                        out.push(prune(item, keep));
                    }
                }
                Value::Array(out)
            }
            scalar => scalar.clone(),
        }
    }

    /// Every node's JSON pointer, in document order, the root (`""`) first.
    fn pointers(v: &Value) -> Vec<String> {
        fn walk(v: &Value, at: String, out: &mut Vec<String>) {
            out.push(at.clone());
            match v {
                Value::Object(map) => {
                    for (key, member) in map {
                        let key = key.replace('~', "~0").replace('/', "~1");
                        walk(member, format!("{at}/{key}"), out);
                    }
                }
                Value::Array(items) => {
                    for (i, item) in items.iter().enumerate() {
                        walk(item, format!("{at}/{i}"), out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        walk(v, String::new(), &mut out);
        out
    }

    fn apply(edit: &Edit, needle: &mut Value) {
        let at = match edit {
            Edit::Leaf { at, .. }
            | Edit::Key { at, .. }
            | Edit::Element { at, .. }
            | Edit::Kind { at } => at,
        };
        let pointer = at.get(&pointers(needle)).clone();
        let node = needle.pointer_mut(&pointer).unwrap();
        match edit {
            Edit::Leaf { to, .. } if !node.is_object() && !node.is_array() && node != to => {
                *node = to.clone();
            }
            Edit::Key { key, value, .. } if node.is_object() => {
                let _ = node
                    .as_object_mut()
                    .unwrap()
                    .insert(key.clone(), value.clone());
            }
            Edit::Element { value, .. } if node.is_array() => {
                node.as_array_mut().unwrap().push(value.clone());
            }
            _ => {
                *node = match node.take() {
                    Value::Object(map) => Value::Array(map.into_iter().map(|(_, v)| v).collect()),
                    Value::Array(items) => {
                        json!({ "a": items.into_iter().next().unwrap_or(Value::Null) })
                    }
                    scalar => Value::Array(vec![scalar]),
                };
            }
        }
    }

    mod strategies {
        use super::*;

        pub(super) fn scalar() -> BoxedStrategy<Value> {
            prop_oneof![
                4 => select(NUMBERS).prop_map(|text| serde_json::from_str::<Value>(text).unwrap()),
                3 => select(STRINGS).prop_map(|text| Value::String(text.to_owned())),
                2 => any::<bool>().prop_map(Value::Bool),
                1 => Just(Value::Null),
            ]
            .boxed()
        }

        fn key() -> BoxedStrategy<String> {
            select(KEYS).prop_map(str::to_owned).boxed()
        }

        /// An object of up to four members. A key drawn twice keeps its
        /// later value, as `jsonb` does.
        fn object_of(inner: BoxedStrategy<Value>) -> BoxedStrategy<Value> {
            vec_of((key(), inner), 0..5)
                .prop_map(|members| Value::Object(members.into_iter().collect()))
                .boxed()
        }

        /// An array: of anything, of objects, of arrays, or with some
        /// elements repeated.
        fn array_of(inner: BoxedStrategy<Value>) -> BoxedStrategy<Value> {
            prop_oneof![
                3 => vec_of(inner.clone(), 0..5).prop_map(Value::Array),
                1 => vec_of(object_of(inner.clone()), 1..4).prop_map(Value::Array),
                1 => vec_of(vec_of(inner.clone(), 0..3).prop_map(Value::Array), 1..4)
                    .prop_map(Value::Array),
                1 => (vec_of(inner, 1..4), vec_of(any::<Index>(), 1..3)).prop_map(
                    |(mut items, repeats)| {
                        for repeat in repeats {
                            let copy = repeat.get(&items).clone();
                            items.push(copy);
                        }
                        Value::Array(items)
                    }
                ),
            ]
            .boxed()
        }

        /// A value with up to `depth` levels of recursion below it.
        pub(super) fn value(depth: u32) -> BoxedStrategy<Value> {
            scalar()
                .prop_recursive(depth, 48, 4, |inner| {
                    prop_oneof![object_of(inner.clone()), array_of(inner)]
                })
                .boxed()
        }

        /// A stored document: mostly an object, sometimes a root array, and
        /// sometimes a root scalar.
        pub(super) fn document() -> BoxedStrategy<Value> {
            prop_oneof![
                6 => object_of(value(3)),
                3 => array_of(value(2)),
                1 => scalar(),
            ]
            .boxed()
        }

        fn keep() -> BoxedStrategy<Vec<bool>> {
            vec_of(proptest::bool::weighted(0.7), 0..32).boxed()
        }

        fn edit() -> BoxedStrategy<Edit> {
            prop_oneof![
                (any::<Index>(), scalar()).prop_map(|(at, to)| Edit::Leaf { at, to }),
                (any::<Index>(), key(), value(1)).prop_map(|(at, key, value)| Edit::Key {
                    at,
                    key,
                    value
                }),
                (any::<Index>(), value(1)).prop_map(|(at, value)| Edit::Element { at, value }),
                any::<Index>().prop_map(|at| Edit::Kind { at }),
            ]
            .boxed()
        }

        fn needle() -> BoxedStrategy<NeedleSpec> {
            prop_oneof![
                1 => value(2).prop_map(NeedleSpec::Random),
                1 => Just(NeedleSpec::Itself),
                2 => (keep(), proptest::option::weighted(0.3, any::<Index>()))
                    .prop_map(|(keep, at)| NeedleSpec::Pruned { keep, at }),
                2 => (keep(), edit()).prop_map(|(keep, edit)| NeedleSpec::NearMiss { keep, edit }),
            ]
            .boxed()
        }

        pub(super) fn case() -> BoxedStrategy<Case> {
            (document(), needle())
                .prop_map(|(stored, needle)| Case { stored, needle })
                .boxed()
        }
    }

    /// Run `body` over a whole proptest run on one runtime and cipher, and
    /// fail with the minimal case and the way to replay it.
    #[cfg(feature = "dynamic")]
    fn run(
        name: &str,
        body: impl Fn(&Scenario, &tokio::runtime::Runtime, &Case) -> Result<(), TestCaseError>,
    ) {
        let config = config();
        let replay = format!(
            "seed {seed}, {cases} cases; replay with PROPTEST_RNG_SEED={seed} PROPTEST_CASES={cases}",
            seed = config.rng_seed,
            cases = config.cases
        );
        eprintln!("json_index generated {name}: {replay}");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let scenario = runtime.block_on(scenario());
        let mut runner = TestRunner::new(config);
        if let Err(error) = runner.run(&strategies::case(), |case| body(&scenario, &runtime, &case))
        {
            panic!("json_index generated {name}: {replay}\n{error}");
        }
    }

    /// The stored document, sealed under the options the scenario's plan
    /// queries under.
    #[cfg(feature = "dynamic")]
    fn sealed(
        scenario: &Scenario,
        runtime: &tokio::runtime::Runtime,
        stored: &Value,
    ) -> JsonDocument {
        runtime.block_on(seal(&scenario.cipher, stored))
    }

    #[cfg(feature = "dynamic")]
    #[test]
    fn contains_as_jsonb_contains() {
        run("@>", |scenario, runtime, case| {
            let (needle, contained) = case.needle();
            let doc = sealed(scenario, runtime, &case.stored);
            let keyset = scenario.cipher.default_keyset();
            let query = runtime
                .block_on(query::contains(&keyset, &scenario.plan, &needle))
                .unwrap();
            prop_assert!(
                !contained || pg_contains(&case.stored, &needle, true),
                "a pruning of the whole document should be contained by it: {} @> {needle}",
                case.stored
            );
            prop_assert_eq!(
                query.matches(doc.selector_set()),
                pg_contains(&case.stored, &needle, true),
                "{} @> {}",
                &case.stored,
                &needle
            );
            // Every query sends its needle in a random order of its own: a
            // second derivation is the same set of pairs and groups, and
            // matches exactly what the first did.
            let again = runtime
                .block_on(query::contains(&keyset, &scenario.plan, &needle))
                .unwrap();
            prop_assert_eq!(&again, &query, "one needle, as sets");
            prop_assert_eq!(
                again.matches(doc.selector_set()),
                query.matches(doc.selector_set()),
                "{} @> {}, sent in another order",
                &case.stored,
                &needle
            );
            Ok(())
        });
    }

    #[cfg(feature = "dynamic")]
    #[test]
    fn is_contained_by_as_jsonb_except_a_root_scalar_in_a_root_array() {
        let excluded = std::cell::Cell::new(0);
        run("<@", |scenario, runtime, case| {
            let (needle, _) = case.needle();
            let doc = sealed(scenario, runtime, &case.stored);
            let keyset = scenario.cipher.default_keyset();
            let query = runtime
                .block_on(query::contained_by(&keyset, &scenario.plan, &needle))
                .unwrap();
            let jsonb = pg_contains(&needle, &case.stored, true);
            if jsonb && scalar_in_array(&case.stored, &needle) {
                excluded.set(excluded.get() + 1);
            }
            prop_assert_eq!(
                query.selector_set().contains(doc.selector_set()),
                jsonb && !scalar_in_array(&case.stored, &needle),
                "{} <@ {}",
                &case.stored,
                &needle
            );
            Ok(())
        });
        assert!(
            excluded.get() > 0,
            "no stored root scalar sat inside a needle root array, so the `<@` exception went unexercised"
        );
    }

    mod given_the_document_strategy {
        use super::*;

        /// Every feature the property relies on, counted over a run's worth
        /// of generated documents, so a change to the generator that stops
        /// producing one fails here.
        #[test]
        fn produces_every_feature_the_property_relies_on() {
            let mut runner = TestRunner::new(config());
            let strategy = strategies::document();
            let docs: Vec<Value> = (0..400)
                .map(|_| strategy.new_tree(&mut runner).unwrap().current())
                .collect();
            assertions::covers_every_feature(&docs);
        }
    }
}

mod given_a_float_at_full_precision {
    //! A number leaf is stored as its shortest round-trip text and parsed
    //! back when it opens: from the sealed root's document text, or from
    //! the node's own entry. Only serde_json's `float_roundtrip` parser
    //! promises the nearest `f64` to that text; without it a value can come
    //! back one unit in the last place off (#1364). Each case seals a
    //! document holding the number and reads it back every way the column
    //! hands it out, comparing bit patterns.

    use proptest::prelude::*;
    use proptest::test_runner::TestRunner;

    use super::*;

    /// The value a property test found coming back as
    /// `-926809.5051008085` (#1364).
    const FOUND: f64 = -926_809.505_100_808_3;

    /// The document a case seals: the number as an array element under a
    /// key, so a walk under `$.list` and the extracted element both reach
    /// it. Its entries, by ordinal: `$`, `$.list`, `$.list[0]`.
    fn document(f: f64) -> Value {
        json!({"list": [f]})
    }

    /// The number back out of each way of reading it, named.
    async fn read_back(cipher: &Cipher, f: f64) -> Vec<(&'static str, Value)> {
        let value = document(f);
        let sealed = seal(cipher, &value).await;
        let entries = seal_with(cipher, &value, &open_root()).await;
        let key = subtree_key(cipher, "$.list", JsonOptions::default())
            .await
            .unwrap();
        let rows = read_rows(&sealed, &key);
        let element =
            eql_simulator::entry_row(&sealed, at(cipher, &sealed, "$.list[0]").await).unwrap();
        vec![
            (
                "the document, from the sealed root",
                open(cipher, sealed).await.unwrap()["list"][0].take(),
            ),
            (
                "the document, from its entries",
                open(cipher, entries).await.unwrap()["list"][0].take(),
            ),
            (
                "the extracted element, as `->` returns it",
                open_extracted(cipher, extracted(cipher, "$.list[*]", element).await)
                    .await
                    .unwrap(),
            ),
            (
                "the walk under $.list",
                open_one(cipher, key.open(rows)).await.unwrap()[0].take(),
            ),
        ]
    }

    /// The bit pattern of `value` as an `f64`, or `None` for a value that
    /// is not a number.
    fn bits(value: &Value) -> Option<u64> {
        value.as_f64().map(f64::to_bits)
    }

    #[tokio::test]
    async fn reads_back_the_value_that_came_back_one_ulp_off() {
        let Scenario { cipher, .. } = scenario().await;
        let wrong: Vec<String> = read_back(&cipher, FOUND)
            .await
            .into_iter()
            .filter(|(_, back)| bits(back) != Some(FOUND.to_bits()))
            .map(|(how, back)| format!("{how} read back {back}"))
            .collect();
        assert!(
            wrong.is_empty(),
            "every read should give back {FOUND:?}: {wrong:#?}"
        );
    }

    /// Any finite `f64` reads back bit for bit, every way. The cases run
    /// under the generated-documents suite's configuration: its fixed seed
    /// and case count, each overridden by `PROPTEST_RNG_SEED` and
    /// `PROPTEST_CASES`, and its regressions file.
    #[test]
    fn reads_back_any_finite_f64_bit_for_bit() {
        let config = given_generated_documents::config();
        let replay = format!(
            "seed {seed}, {cases} cases; replay with PROPTEST_RNG_SEED={seed} PROPTEST_CASES={cases}",
            seed = config.rng_seed,
            cases = config.cases
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let Scenario { cipher, .. } = runtime.block_on(scenario());
        let finite = proptest::num::f64::ANY.prop_filter("a finite f64", |f| f.is_finite());
        let mut runner = TestRunner::new(config);
        let outcome = runner.run(&finite, |f| {
            for (how, back) in runtime.block_on(read_back(&cipher, f)) {
                prop_assert_eq!(
                    bits(&back),
                    Some(f.to_bits()),
                    "{} should read back {:?}, read back {}",
                    how,
                    f,
                    back
                );
            }
            Ok(())
        });
        if let Err(error) = outcome {
            panic!("json_index full-precision floats: {replay}\n{error}");
        }
    }
}

// =============================================================================
// Queries
// =============================================================================

#[cfg(feature = "dynamic")]
mod given_a_containment_query {
    use super::*;

    #[tokio::test]
    async fn serializes_as_the_needle_operand_and_derives_no_key() {
        let (cipher, generates, _) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let query = query::contains(&keyset, &plan, &json!({"a": [{"x": 1}]}))
            .await
            .unwrap();
        let wire = serde_json::to_value(&query).unwrap();
        assert_eq!(
            wire["sv"].as_array().unwrap().len(),
            2,
            "$ and $.a sit outside the element"
        );
        assert_eq!(
            wire["el"].as_array().unwrap().len(),
            1,
            "one group for the one element"
        );
        assert_eq!(
            wire["el"][0]["sv"].as_array().unwrap().len(),
            2,
            "the element and its x"
        );
        assert!(
            wire.get("alt").is_none(),
            "an object needle carries no alternative: {wire}"
        );
        assert_eq!(
            generates.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a query mints no key"
        );

        let scalar = query::contains(&keyset, &plan, &json!("a")).await.unwrap();
        let wire = serde_json::to_value(&scalar).unwrap();
        assert!(
            wire.get("alt").is_some(),
            "a root scalar carries its root-array alternative"
        );
    }
}

#[cfg(feature = "dynamic")]
mod given_equality_at_the_root {
    use super::*;

    /// At the root, equality is of the root value: `1` at `$` matches a
    /// stored `1` and not a stored `[1]`, which containment of the scalar
    /// `1` would.
    #[tokio::test]
    async fn matches_the_root_value_and_not_an_array_holding_it() {
        let Scenario { cipher, plan } = scenario().await;
        let keyset = cipher.default_keyset();
        let at_root = query::eq_at(&keyset, &plan, "$", &json!(1)).await.unwrap();
        let contains = query::contains(&keyset, &plan, &json!(1)).await.unwrap();
        let scalar = seal(&cipher, &json!(1)).await;
        let array = seal(&cipher, &json!([1])).await;
        assert!(
            at_root.matches(scalar.selector_set()),
            "1 at `$` matches a stored 1"
        );
        assert!(
            !at_root.matches(array.selector_set()),
            "1 at `$` does not match a stored [1]"
        );
        assert!(contains.matches(array.selector_set()), "jsonb: [1] @> 1");
        assert!(
            serde_json::to_value(&at_root).unwrap().get("alt").is_none(),
            "equality at the root carries no alternative"
        );
    }
}

#[cfg(feature = "dynamic")]
mod given_an_accessor {
    use super::query::Op;
    use super::*;

    #[tokio::test]
    async fn matches_the_value_at_its_path() {
        let Scenario { cipher, plan } = scenario().await;
        let keyset = cipher.default_keyset();
        let doc = seal(&cipher, &fixture()).await;
        let projection = doc.selector_set();
        for (path, value, matches, what) in [
            ("$.nested.list[*].x", json!(2), true, "an element's x is 2"),
            ("$.nested.list[*].x", json!(3), false, "no element's x is 3"),
            ("$.nested.deep", json!("constant"), true, "the deep string"),
            ("$.number", json!("1"), false, "a string is not the number"),
        ] {
            let query = query::eq_at(&keyset, &plan, path, &value).await.unwrap();
            assert_eq!(query.matches(projection), matches, "{what}");
        }
    }

    /// An ordering at a path: the path's selector and a leaf term that
    /// orders as the stored leaf's does, under native byte comparison. The
    /// plan declares the paths it orders, the document is sealed with them,
    /// and the query runs under them.
    #[tokio::test]
    async fn orders_as_the_stored_leaf_at_an_ordered_path() {
        let Scenario { cipher, .. } = scenario().await;
        let keyset = cipher.default_keyset();
        let plan = ordered_plan();
        let doc = seal_with(&cipher, &fixture(), &ordered()).await;
        let number = &doc.entries()[at(&cipher, &doc, "$.number").await];
        let hello = &doc.entries()[at(&cipher, &doc, "$.hello").await];
        let bound = query::ordering_at(&keyset, &plan, Op::GteAt, "$.number", &json!(0))
            .await
            .unwrap();
        assert_eq!(
            bound.selector().as_bytes(),
            number.selector(),
            "the bound asks at $.number"
        );
        assert!(
            bound.ordering_term() < number.ordering_term().unwrap(),
            "0 < 1"
        );
        let above = query::ordering_at(&keyset, &plan, Op::LtAt, "$.number", &json!(5))
            .await
            .unwrap();
        assert!(
            above.ordering_term() > number.ordering_term().unwrap(),
            "5 > 1"
        );
        let text = query::ordering_at(&keyset, &plan, Op::GtAt, "$.hello", &json!("world-0"))
            .await
            .unwrap();
        assert!(
            text.ordering_term() < hello.ordering_term().unwrap(),
            "world-0 < world-1"
        );
        let (lo, hi) = query::between_at(&keyset, &plan, "$.number", &json!(0), &json!(5))
            .await
            .unwrap();
        assert!(
            lo.ordering_term() < hi.ordering_term(),
            "the range's bounds are in order"
        );
        assert_eq!(
            lo.selector().as_bytes(),
            number.selector(),
            "the range asks at $.number"
        );
        let wire = serde_json::to_value(&lo).unwrap();
        assert_eq!(
            wire.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["op", "s"],
            "a bound's wire keys"
        );
    }

    /// Refusals, before any term is derived: a text that is not a path, a
    /// leaf kind that has no ordering, and a path the plan does not order
    /// (no stored leaf there carries a term, so the comparison would match
    /// no row). A plan that orders no path, as the default plan does,
    /// answers no ordering at all, and the data plan says so with a reason
    /// of its own.
    #[tokio::test]
    async fn refuses_a_bad_path_an_unordered_leaf_or_a_path_the_plan_does_not_order() {
        let Scenario {
            cipher,
            plan: default_plan,
        } = scenario().await;
        let keyset = cipher.default_keyset();
        let plan = ordered_plan();
        let bad_path = query::eq_at(&keyset, &plan, "address.city", &json!("Sydney")).await;
        assertions::query_refused_by_term(
            &bad_path,
            |e| matches!(e, TermError::JsonPath(_)),
            "a text that is not a path",
        );
        let unordered = query::ordering_at(&keyset, &plan, Op::GteAt, "$.flag", &json!(true)).await;
        assertions::query_refused_by_term(
            &unordered,
            |e| matches!(e, TermError::JsonLeafNotOrdered),
            "a boolean has no ordering",
        );
        let not_ordered =
            query::ordering_at(&keyset, &plan, Op::LtAt, "$.nested.deep", &json!("z")).await;
        assertions::query_refused_by_term(
            &not_ordered,
            |e| matches!(e, TermError::JsonPathNotOrdered),
            "a path the plan does not order",
        );
        let not_answered =
            query::between_at(&keyset, &default_plan, "$.number", &json!(0), &json!(5)).await;
        assertions::query_not_answered(&not_answered, "the default plan orders no path");
    }

    /// An ordering at a wildcard path is covered by the wildcard. One at a
    /// position is refused whatever the plan orders: `->` reads a position
    /// as the wildcard and would compare the first element, not the one
    /// named.
    #[tokio::test]
    async fn orders_at_a_wildcard_and_refuses_a_position() {
        let Scenario { cipher, .. } = scenario().await;
        let keyset = cipher.default_keyset();
        let by_element = query::plan(&ordering(&["$.nested.list[*].x"]));
        let wildcard = query::ordering_at(
            &keyset,
            &by_element,
            Op::GtAt,
            "$.nested.list[*].x",
            &json!(0),
        )
        .await;
        assert!(
            wildcard.is_ok(),
            "the wildcard the plan orders: {wildcard:?}"
        );
        for path in ["$.nested.list[1].x", "$.nested.list[0].x"] {
            let refused = query::ordering_at(&keyset, &by_element, Op::GtAt, path, &json!(0)).await;
            assertions::query_refused_by_term(
                &refused,
                |e| matches!(e, TermError::JsonOrderingAtPosition),
                &format!("{path} with gt_at"),
            );
            let refused = query::between_at(&keyset, &by_element, path, &json!(0), &json!(5)).await;
            assertions::query_refused_by_term(
                &refused,
                |e| matches!(e, TermError::JsonOrderingAtPosition),
                &format!("{path} with between_at"),
            );
        }
    }

    /// Equality at a path compares one value: an object or an array would
    /// be containment, which `contains` asks for.
    #[tokio::test]
    async fn refuses_a_container_for_equality() {
        let Scenario { cipher, .. } = scenario().await;
        let keyset = cipher.default_keyset();
        let plan = ordered_plan();
        for container in [json!({"deep": "constant"}), json!([]), json!([{"x": 1}])] {
            let refused = query::eq_at(&keyset, &plan, "$.nested", &container).await;
            assertions::query_refused_by_term(
                &refused,
                |e| matches!(e, TermError::JsonValueNotScalar),
                &container.to_string(),
            );
        }
    }

    /// An accessor whose path or bounds the index refuses is refused by
    /// the check a caller runs before it has a keyset, which takes no
    /// cipher: the keyset the query is for is not loaded for it.
    #[tokio::test]
    async fn is_refused_before_its_keyset_loads() {
        let (cipher, loads) = common::loads_counting_cipher().await;
        let plan = ordered_plan();
        let eq = query::check_at(&plan, Op::EqAt, "address.city", &json!("Sydney"));
        assertions::query_refused_by_term(
            &eq,
            |e| matches!(e, TermError::JsonPath(_)),
            "eq_at at a bad path",
        );
        let between = query::check_between_at(&plan, "address.age", &json!(1), &json!(2));
        assertions::query_refused_by_term(
            &between,
            |e| matches!(e, TermError::JsonPath(_)),
            "between_at at a bad path",
        );
        let unordered = query::check_between_at(&plan, "$.flag", &json!(false), &json!(true));
        assertions::query_refused_by_term(
            &unordered,
            |e| matches!(e, TermError::JsonLeafNotOrdered),
            "between_at over booleans",
        );
        let not_ordered = query::check_at(&plan, Op::LtAt, "$.nested.deep", &json!("z"));
        assertions::query_refused_by_term(
            &not_ordered,
            |e| matches!(e, TermError::JsonPathNotOrdered),
            "a path the plan does not order",
        );
        let at_position = query::check_at(&plan, Op::GteAt, "$.nested.list[0].x", &json!(1));
        assertions::query_refused_by_term(
            &at_position,
            |e| matches!(e, TermError::JsonOrderingAtPosition),
            "an ordering at a position",
        );
        assert_eq!(
            loads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no keyset was loaded for a refused query"
        );
        // The same query with a path the index takes passes the check, and
        // deriving it loads the keyset.
        query::check_at(&plan, Op::EqAt, "$.address.city", &json!("Sydney")).unwrap();
        let tenant = cipher.keyset(stack_kms::IdentifiedBy::Name("tenant".to_string().into()));
        let _ = query::eq_at(&tenant, &plan, "$.address.city", &json!("Sydney"))
            .await
            .unwrap();
        assert_eq!(
            loads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a query the index takes loads the keyset"
        );
    }
}

// =============================================================================
// The index as data
// =============================================================================

mod given_the_json_index {
    use stack_encrypt::target::Index;

    use super::*;

    /// The index names its options in its spec, the data form a plan
    /// carries, and the value `Json` is the index under the defaults.
    #[test]
    fn names_its_options_in_its_spec() {
        let options = ordered();
        let index = Json::new(options.clone());
        assert_eq!(index.options(), &options, "the index's options");
        assert_eq!(
            Index::<Value>::spec(&index),
            IndexSpec::Json(options),
            "the index's spec"
        );
        assert_eq!(Json, Json::default(), "the value is the default index");
        assert_eq!(
            Index::<Value>::spec(&Json),
            IndexSpec::Json(JsonOptions::default()),
            "the default index's spec"
        );
    }
}

#[cfg(feature = "dynamic")]
mod given_the_json_index_spec {
    use super::*;
    use stack_encrypt::AsProtectedRef as _;

    /// The spec's wire form is a fixed contract with stored data and the Go
    /// guest, so its strings are pinned literally.
    #[test]
    fn has_a_wire_form() {
        use stack_encrypt::dynamic::{not_admitted, Reason, ValueKind};
        assert_eq!(
            IndexSpec::parse("json"),
            Some(IndexSpec::Json(JsonOptions::default())),
            "`json` parses as the default index"
        );
        assert_eq!(
            IndexSpec::Json(JsonOptions::default()).output_key(),
            "json",
            "the default index's key"
        );
        assert_eq!(
            serde_json::to_value(IndexSpec::Json(JsonOptions::default())).unwrap(),
            json!("json"),
            "the default index is written as its key"
        );
        assert_eq!(
            serde_json::to_value(IndexSpec::Json(open_root())).unwrap(),
            json!({"json": {"sealed_root": false, "ordered": []}}),
            "every option is written when any is not the default"
        );
        let frame =
            recipher_frame::serde::to_vec(&json!({"json": {"sealed_root": false}})).unwrap();
        assert_eq!(
            IndexSpec::from_frame(frame.as_protected_ref()).unwrap(),
            IndexSpec::Json(open_root()),
            "an option read from a frame"
        );
        let frame = recipher_frame::serde::to_vec(&json!({"json": {"nope": true}})).unwrap();
        assert!(
            IndexSpec::from_frame(frame.as_protected_ref()).is_err(),
            "an unknown option refuses the index"
        );
        // The ordered paths ride in `ordered`, written in their canonical
        // order and read back parsed; a text that is not a path refuses the
        // index.
        let ordered = IndexSpec::Json(ordering(&["$.orders[*].total", "$.age", "$.age"]));
        assert_eq!(
            serde_json::to_value(&ordered).unwrap(),
            json!({"json": {"sealed_root": true, "ordered": ["$.age", "$.orders[*].total"]}}),
            "ordered paths are written once, in canonical order"
        );
        let frame = recipher_frame::serde::to_vec(
            &json!({"json": {"ordered": ["$.age", "$.orders[*].total"]}}),
        )
        .unwrap();
        assert_eq!(
            IndexSpec::from_frame(frame.as_protected_ref()).unwrap(),
            ordered,
            "ordered paths read back parsed"
        );
        let frame = recipher_frame::serde::to_vec(&json!({"json": {"ordered": ["age"]}})).unwrap();
        assert!(
            IndexSpec::from_frame(frame.as_protected_ref()).is_err(),
            "a text that is not a path refuses the index"
        );
        // A position in an ordered path refuses the index too: no ordering
        // can reach the leaf it names.
        let frame =
            recipher_frame::serde::to_vec(&json!({"json": {"ordered": ["$.scores[2]"]}})).unwrap();
        assert!(
            IndexSpec::from_frame(frame.as_protected_ref()).is_err(),
            "a position in an ordered path refuses the index"
        );
        assert_eq!(
            not_admitted(ValueKind::Object, &IndexSpec::Json(JsonOptions::default())),
            Some(Reason::JsonIndexPending),
            "the data plan does not admit the JSON index yet"
        );
    }
}

// =============================================================================
// Assertions
// =============================================================================

mod assertions {
    use std::fmt::Debug;

    use super::*;

    pub(super) fn one_entry_per_node(doc: &JsonDocument, value: &Value, what: &str) {
        assert_eq!(
            doc.entries().len(),
            nodes(value),
            "{what}: one entry per node"
        );
    }

    pub(super) async fn opens_to(cipher: &Cipher, doc: JsonDocument, expected: &Value, what: &str) {
        let opened = open(cipher, doc).await;
        assert!(
            matches!(&opened, Ok(value) if value == expected),
            "{what}: should open to {expected}, opened {opened:?}"
        );
    }

    /// `result` is the term error `is` picks out.
    pub(super) fn refused_by_term<T: Debug>(
        result: &Result<T, Error>,
        is: impl Fn(&TermError) -> bool,
        what: &str,
    ) {
        assert!(
            matches!(result, Err(Error::Term(error)) if is(error)),
            "{what}: refused with the wrong outcome: {result:?}"
        );
    }

    /// `result` is a shape mismatch, naming `expected` when one is given.
    pub(super) fn refused_as_opened_type<T: Debug>(
        result: &Result<T, Error>,
        expected: Option<&str>,
        what: &str,
    ) {
        assert!(
            matches!(result, Err(Error::OpenedType { expected: got }) if expected.is_none_or(|e| e == *got)),
            "{what}: should be refused as a shape mismatch expecting {expected:?}, got {result:?}"
        );
    }

    /// `result` is the refusal of an entry that is genuine but is not the
    /// one asked for: another path's, or a row the walk did not reach.
    pub(super) fn refused_as_wrong_entry<T: Debug>(result: &Result<T, Error>, what: &str) {
        assert!(
            matches!(result, Err(Error::JsonWrongEntry { .. })),
            "{what}: should be refused as the wrong entry, got {result:?}"
        );
    }

    /// `result` is tamper evidence: the authentication failed.
    pub(super) fn refused_as_tampered<T: Debug>(result: &Result<T, Error>, what: &str) {
        assert!(
            matches!(result, Err(Error::Aead)),
            "{what}: should fail authentication, got {result:?}"
        );
    }

    /// `result` is the refusal of an entry `->` returned that did not open
    /// alone: a container with children, or an altered entry.
    pub(super) fn refused_as_not_a_leaf<T: Debug>(result: &Result<T, Error>, what: &str) {
        assert!(
            matches!(result, Err(Error::JsonNotALeaf)),
            "{what}: should be refused as not a leaf, got {result:?}"
        );
    }

    /// `result` is a query the index refused with the term error `is`
    /// picks out, which the data plan hands on as its cipher error.
    #[cfg(feature = "dynamic")]
    pub(super) fn query_refused_by_term<T: Debug>(
        result: &Result<T, stack_encrypt::dynamic::Error>,
        is: impl Fn(&TermError) -> bool,
        what: &str,
    ) {
        assert!(
            matches!(
                result,
                Err(stack_encrypt::dynamic::Error::Cipher(Error::Term(error))) if is(error)
            ),
            "{what}: refused with the wrong outcome: {result:?}"
        );
    }

    /// `result` is a query the data plan refused because the field does
    /// not answer its operator.
    #[cfg(feature = "dynamic")]
    pub(super) fn query_not_answered<T: Debug>(
        result: &Result<T, stack_encrypt::dynamic::Error>,
        what: &str,
    ) {
        let reason = result.as_ref().err().and_then(|error| error.reason());
        assert_eq!(
            reason,
            Some(stack_encrypt::dynamic::Reason::OperatorNotAnswered),
            "{what}: should not be answered, got {result:?}"
        );
    }

    /// `@>` over the projections is the model's `jsonb @>`.
    #[cfg(feature = "dynamic")]
    pub(super) fn contains_as_jsonb(
        query: &JsonQuery,
        doc: &JsonDocument,
        stored: &Value,
        needle: &Value,
    ) {
        assert_eq!(
            query.matches(doc.selector_set()),
            pg_contains(stored, needle, true),
            "{stored} @> {needle}"
        );
    }

    /// `<@` is the model's `jsonb <@`, but for a stored root scalar in a
    /// needle root array.
    #[cfg(feature = "dynamic")]
    pub(super) fn is_contained_by_as_jsonb(
        query: &JsonQuery,
        doc: &JsonDocument,
        stored: &Value,
        needle: &Value,
    ) {
        assert_eq!(
            query.selector_set().contains(doc.selector_set()),
            pg_contains(needle, stored, true) && !scalar_in_array(stored, needle),
            "{stored} <@ {needle}"
        );
    }

    /// Every feature the generator is meant to cover appears in `docs`.
    pub(super) fn covers_every_feature(docs: &[Value]) {
        #[derive(Debug, Default)]
        struct Census {
            root_objects: usize,
            root_arrays: usize,
            root_scalars: usize,
            empty_objects: usize,
            empty_arrays: usize,
            arrays_of_objects: usize,
            arrays_of_arrays: usize,
            duplicate_elements: usize,
            keys_on_two_levels: usize,
            float_spelled_integers: usize,
            numeric_strings: usize,
            booleans: usize,
            nulls: usize,
            max_depth: usize,
        }
        fn walk<'v>(
            census: &mut Census,
            v: &'v Value,
            depth: usize,
            keys: &mut std::collections::BTreeMap<&'v str, std::collections::BTreeSet<usize>>,
        ) {
            census.max_depth = census.max_depth.max(depth);
            match v {
                Value::Object(map) => {
                    census.empty_objects += usize::from(map.is_empty());
                    for (key, member) in map {
                        let _ = keys.entry(key).or_default().insert(depth);
                        walk(census, member, depth + 1, keys);
                    }
                }
                Value::Array(items) => {
                    census.empty_arrays += usize::from(items.is_empty());
                    census.arrays_of_objects += usize::from(items.iter().any(Value::is_object));
                    census.arrays_of_arrays += usize::from(items.iter().any(Value::is_array));
                    census.duplicate_elements += usize::from(
                        items
                            .iter()
                            .enumerate()
                            .any(|(i, a)| items[i + 1..].contains(a)),
                    );
                    for item in items {
                        walk(census, item, depth + 1, keys);
                    }
                }
                Value::Number(n) => {
                    census.float_spelled_integers +=
                        usize::from(n.is_f64() && n.as_f64().is_some_and(|f| f.fract() == 0.0));
                }
                Value::String(s) => census.numeric_strings += usize::from(s.parse::<f64>().is_ok()),
                Value::Bool(_) => census.booleans += 1,
                Value::Null => census.nulls += 1,
            }
        }
        let mut census = Census::default();
        for doc in docs {
            match doc {
                Value::Object(_) => census.root_objects += 1,
                Value::Array(_) => census.root_arrays += 1,
                _ => census.root_scalars += 1,
            }
            let mut keys = std::collections::BTreeMap::new();
            walk(&mut census, doc, 0, &mut keys);
            census.keys_on_two_levels += usize::from(
                keys.values()
                    .any(|depths: &std::collections::BTreeSet<usize>| depths.len() > 1),
            );
        }
        for (what, count) in [
            ("root objects", census.root_objects),
            ("root arrays", census.root_arrays),
            ("root scalars", census.root_scalars),
            ("empty objects", census.empty_objects),
            ("empty arrays", census.empty_arrays),
            ("arrays of objects", census.arrays_of_objects),
            ("arrays of arrays", census.arrays_of_arrays),
            ("duplicate array elements", census.duplicate_elements),
            ("a key on two levels", census.keys_on_two_levels),
            ("integers spelled as floats", census.float_spelled_integers),
            ("strings spelled as numbers", census.numeric_strings),
            ("booleans", census.booleans),
            ("nulls", census.nulls),
        ] {
            assert!(
                count > 0,
                "the generated documents should hold {what}: {census:?}"
            );
        }
        assert!(
            census.max_depth >= 4,
            "the generated documents should nest at least four levels: {census:?}"
        );
    }
}
