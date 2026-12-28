//! A document field's JSON operators and reads through the data plan, with
//! the engine's own JSON index behind the target: what a binding names by
//! operator (`contains`, `eq_at`, the orderings at a path, `selector`,
//! `subtree`, `children`, `child_count`, `element_match`, `match`), the operand each derives and the
//! type it binds as, the refusals made before anything is derived, and
//! reads opened against the request that prepared them.
//!
//! The resolver here stores the engine's `JsonDocument` as JSON, so the
//! whole path runs inside this crate. `packages/eql/tests/encryption/tests/
//! json_tree_data_plan.rs` runs the same path through eql-bindings' table.
#![cfg(feature = "dynamic")]

mod common;

use stack_encrypt::AsProtectedRef as _;
use std::collections::BTreeMap;

use base64ct::{Base64, Encoding};
use serde_json::{json, Value};
use stack_encrypt::dynamic::{
    self,
    frame::{Frame, OwnedFrame},
    record, Op, Operand, QueryTerm, Reason, TargetDescriptor, TargetError, TargetOptions,
    TargetResolver, ValueKind,
};
use stack_encrypt::eql_simulator;
use stack_encrypt::index::json::{JsonDocument, Tag};
use stack_encrypt::target::{Borrowed, IndexSpec};
use stack_encrypt::{CipherText, Encrypt, KeysetCipher, Label, NonEmpty, Pending, StackCipher};
use stack_kms::{DataKeySource, IndexKeySource};

/// What the helpers below run over: any key source a test builds its
/// cipher on.
trait Source: DataKeySource + IndexKeySource + Send + Sync + 'static {}
impl<K: DataKeySource + IndexKeySource + Send + Sync + 'static> Source for K {}

/// A resolver holding one type, `JsonSearch`, sealed with the engine's
/// JSON index under the options the plan resolved. It stores the
/// `JsonDocument` as JSON and needs no query twin: the JSON operators are
/// derived by the engine, not the resolver.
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
        .with_leaf_query_sql_domain("eql_v4.query_json_leaf")
        .with_elements_query_sql_domain("eql_v4.query_json_elements")
        .with_predicate_query_sql_domain("eql_v4.query_json_predicate")]
    }

    fn encrypt<'a, K: 'static>(
        &self,
        _: &str,
        options: Option<&TargetOptions>,
        keyset: &'a KeysetCipher<'_, K>,
        label: &Label,
        parts: &stack_encrypt::context::DeclaredContext,
        plaintext: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        let options = options
            .and_then(TargetOptions::json)
            .cloned()
            .unwrap_or_default();
        let document =
            dynamic::read_json(plaintext).map_err(|e| TargetError::Other(Box::new(e)))?;
        Ok(keyset
            .run(
                stack_encrypt::target::json_document::<_, Borrowed>(options),
                document.value(),
                parts.clone().under(NonEmpty::from(label.clone())),
            )
            .try_map(|doc| {
                serde_json::to_vec(&doc).map_err(|e| stack_encrypt::Error::Other(Box::new(e)))
            }))
    }

    fn decrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: &'a StackCipher<K>,
        _: &Label,
        _: &stack_encrypt::context::DeclaredContext,
        _: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
        unreachable!("these tests open documents through reads")
    }

    fn query<'a, K: 'static>(
        &self,
        _: &str,
        _: &IndexSpec,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &stack_encrypt::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        unreachable!("the JSON operators are the engine's")
    }
}

/// `profile` under `users/profile`, ordering `$.age` and every visit's
/// `at`, as a binding writes it.
fn plan() -> record::Plan {
    plan_of(json!({
        "name": "JsonSearch",
        "options": {"ordered": ["$.age", "$.visits[*].at"]}
    }))
}

fn plan_of(target: Value) -> record::Plan {
    parsed(&json!({
        "profile": {"context": ["users", "profile"], "type": "json", "null": "sql", "target": target}
    }))
}

/// [`plan_of`], as a binding sends it for a caller that added a scope,
/// such as a tenant, and for a seal or a read, a binding, such as a row
/// ID. The scope extends the field's context, and `"bind"` carries the
/// binding. A query takes no binding.
fn scoped_plan_of(target: Value, scope: u64, binding: Option<u64>) -> record::Plan {
    let mut wire = json!({
        "profile": {
            "context": [["users", "profile"], scope],
            "type": "json",
            "null": "sql",
            "target": target
        }
    });
    if let Some(binding) = binding {
        wire["bind"] = json!([binding]);
    }
    parsed(&wire)
}

fn parsed(wire: &Value) -> record::Plan {
    record::Plan::from_frame_with(
        dynamic::frame::serde::to_vec(wire)
            .unwrap()
            .as_protected_ref(),
        &Documents,
    )
    .unwrap()
}

fn frame<T: Encrypt>(value: T) -> OwnedFrame {
    OwnedFrame::of(value).unwrap()
}

/// A JSON value as a frame: what a binding sends as an input or a request.
fn json_frame(value: &Value) -> OwnedFrame {
    OwnedFrame::from_buffer(dynamic::frame::serde::to_vec(value).unwrap()).unwrap()
}

async fn term<K: Source>(
    keyset: &KeysetCipher<'_, K>,
    plan: &record::Plan,
    operator: &str,
    input: Value,
) -> QueryTerm {
    term_pending(keyset, plan, operator, &input).await.unwrap()
}

/// A query term for the `profile` field, not yet awaited.
fn term_pending<'a, K: Send + Sync + 'static>(
    keyset: &'a KeysetCipher<'_, K>,
    plan: &record::Plan,
    operator: &str,
    input: &Value,
) -> Pending<'a, QueryTerm, K> {
    dynamic::query_term(
        keyset,
        plan,
        "profile",
        Op::parse(operator).unwrap(),
        json_frame(input),
        &Documents,
    )
    .unwrap()
}

/// A document sealed through the plan, as the engine's `JsonDocument`.
async fn seal<K: Source>(
    keyset: &KeysetCipher<'_, K>,
    plan: &record::Plan,
    document: &Value,
) -> JsonDocument {
    let row = seal_pending(keyset, plan, document).await.unwrap();
    stored(&row, "profile")
}

/// A row with `document` in its `profile` field, not yet sealed.
fn seal_pending<'a, K: Send + Sync + 'static>(
    keyset: &'a KeysetCipher<'_, K>,
    plan: &record::Plan,
    document: &Value,
) -> Pending<'a, stack_encrypt::StackCipherText, K> {
    let text = document.to_string();
    record::encrypt_with(
        keyset,
        frame(BTreeMap::from([("profile", text.as_str())])),
        plan,
        &Documents,
    )
    .unwrap()
}

/// The document a sealed row stores for `field`.
fn stored(row: &stack_encrypt::StackCipherText, field: &str) -> JsonDocument {
    let CipherText::Map(fields) = row else {
        panic!("a row is a map")
    };
    let Some((_, CipherText::Map(outputs))) = fields.iter().find(|(name, _)| name == field) else {
        panic!("{field} is a map of outputs")
    };
    let Some((_, CipherText::Passthrough(payload))) = outputs.iter().find(|(key, _)| key == "eql")
    else {
        panic!("{field}'s stored value is a passthrough")
    };
    let bytes: bytes::Bytes = dynamic::frame::serde::from_slice(&payload.0).unwrap();
    serde_json::from_slice(&bytes.0).unwrap()
}

fn tag(text: &str) -> Tag {
    Base64::decode_vec(text).unwrap().try_into().unwrap()
}

/// The entry `doc -> selector` returns: the first carrying the selector.
fn extracted(doc: &JsonDocument, selector: &str) -> Vec<String> {
    let selector = tag(selector);
    doc.entries()
        .iter()
        .position(|entry| entry.selector() == &selector)
        .map(|j| {
            serde_json::to_value(eql_simulator::entry_row(doc, j).unwrap())
                .unwrap()
                .to_string()
        })
        .into_iter()
        .collect()
}

/// The rows `json_tree_children(doc, token)` returns, one group each: the
/// children of the node the token names, in ordinal order, at depth 1.
fn children(doc: &JsonDocument, token: &str) -> Vec<Vec<String>> {
    eql_simulator::json_tree_children(doc, &tag(token))
        .into_iter()
        .map(|(j, _, _)| {
            let mut wire = serde_json::to_value(eql_simulator::entry_row(doc, j).unwrap()).unwrap();
            wire["d"] = json!(1);
            vec![wire.to_string()]
        })
        .collect()
}

/// The rows `json_tree_subtree(doc, tokens, 0)` returns: each node with
/// its depth grafted.
fn subtree(doc: &JsonDocument, tokens: &[String]) -> Vec<String> {
    let tokens: Vec<Tag> = tokens.iter().map(|t| tag(t)).collect();
    eql_simulator::json_tree_subtree(doc, &tokens)
        .into_iter()
        .map(|(j, _, d)| {
            let mut wire = serde_json::to_value(eql_simulator::entry_row(doc, j).unwrap()).unwrap();
            wire["d"] = json!(d);
            wire.to_string()
        })
        .collect()
}

async fn open<K: Source>(
    keyset: &KeysetCipher<'_, K>,
    plan: &record::Plan,
    request: Value,
    groups: Vec<Vec<String>>,
) -> Result<Vec<Vec<Value>>, stack_encrypt::Error> {
    let opened = open_pending(keyset, plan, &request, &groups).await?;
    Ok(opened_values(&opened))
}

/// A read of the `profile` field over `groups`, not yet awaited.
fn open_pending<'a, K: Send + Sync + 'static>(
    keyset: &'a KeysetCipher<'_, K>,
    plan: &record::Plan,
    request: &Value,
    groups: &Vec<Vec<String>>,
) -> Pending<'a, OwnedFrame, K> {
    dynamic::json_open(
        keyset,
        plan,
        "profile",
        json_frame(request),
        frame(groups),
        &Documents,
    )
    .unwrap()
}

/// The values a read opened, one list for each group of rows.
fn opened_values(opened: &OwnedFrame) -> Vec<Vec<Value>> {
    let groups: Vec<Vec<bytes::Bytes>> =
        dynamic::frame::serde::from_slice(opened.frame().as_bytes()).unwrap();
    groups
        .into_iter()
        .map(|g| {
            g.into_iter()
                .map(|b| serde_json::from_slice(&b.0).unwrap())
                .collect()
        })
        .collect()
}

/// A `children` read of the `profile` field over `groups`: per group, the
/// children it opened.
async fn open_children<K: Source>(
    keyset: &KeysetCipher<'_, K>,
    plan: &record::Plan,
    request: Value,
    groups: Vec<Vec<String>>,
) -> Result<Vec<Vec<Opened>>, stack_encrypt::Error> {
    let opened = open_pending(keyset, plan, &request, &groups).await?;
    let groups: Vec<Vec<ChildMap>> =
        dynamic::frame::serde::from_slice(opened.frame().as_bytes()).unwrap();
    Ok(groups
        .into_iter()
        .map(|group| group.into_iter().map(ChildMap::opened).collect())
        .collect())
}

/// One child as the frame carries it: its key or its index, and its
/// value's JSON text.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildMap {
    key: Option<String>,
    index: Option<u64>,
    json: bytes::Bytes,
}

impl ChildMap {
    fn opened(self) -> Opened {
        let value = serde_json::from_slice(&self.json.0).unwrap();
        match (self.key, self.index) {
            (Some(key), None) => Opened::Member(key, value),
            (None, Some(index)) => Opened::Element(index, value),
            (key, index) => panic!("a child has a key or an index: {key:?}, {index:?}"),
        }
    }
}

/// What a child opened to: an object's member by its key, or an array's
/// element by its index, with its value.
#[derive(Debug, PartialEq)]
enum Opened {
    Member(String, Value),
    Element(u64, Value),
}

/// A byte string read out of a frame.
mod bytes {
    pub struct Bytes(pub Vec<u8>);
    impl<'de> serde::Deserialize<'de> for Bytes {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl serde::de::Visitor<'_> for V {
                type Value = Bytes;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("bytes")
                }
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Bytes, E> {
                    Ok(Bytes(v.to_vec()))
                }
                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Bytes, E> {
                    Ok(Bytes(v))
                }
            }
            d.deserialize_bytes(V)
        }
    }
}

/// Each operator derives an operand in the encoding it names, bound as the
/// domain the target names for it: a needle for containment and `eq_at`,
/// a leaf operand for an ordering, text for a selector or a node's token,
/// and a text array for a subtree read.
#[tokio::test]
async fn every_operator_derives_its_tagged_operand() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let plan = plan();
    let needle = |term: &QueryTerm| match term.operand() {
        Operand::One(bytes) => serde_json::from_slice::<Value>(bytes).unwrap(),
        other => panic!("{}: {other:?}", term.operator()),
    };

    for (operator, input) in [
        ("contains", json!({"json": r#"{"name": "Alice"}"#})),
        (
            "contained_by",
            json!({"json": r#"{"name": "Alice", "age": 1}"#}),
        ),
        ("eq_at", json!({"path": "$.visits[*].at", "json": "3"})),
    ] {
        let term = term(&keyset, &plan, operator, input).await;
        assert_eq!(term.encoding(), "eql", "{operator}");
        assert_eq!(term.domain(), Some("eql_v4.query_json"), "{operator}");
        assert!(needle(&term).is_object(), "{operator}");
    }
    // Equality at a path is a containment needle, the shape `contains`
    // derives; an ordering at the same path is a leaf operand, another.
    let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    let at_age = json!({"path": "$.age", "json": "40"});
    let contains = needle(
        &term(
            &keyset,
            &plan,
            "contains",
            json!({"json": r#"{"age": 40}"#}),
        )
        .await,
    );
    let eq = needle(&term(&keyset, &plan, "eq_at", at_age.clone()).await);
    let lt = needle(&term(&keyset, &plan, "lt_at", at_age).await);
    assert_eq!(keys(&eq), keys(&contains), "eq_at is a needle: {eq}");
    assert_ne!(keys(&lt), keys(&eq), "an ordering is a leaf operand: {lt}");
    for operator in ["lt_at", "lte_at", "gt_at", "gte_at"] {
        let term = term(
            &keyset,
            &plan,
            operator,
            json!({"path": "$.age", "json": "40"}),
        )
        .await;
        assert_eq!(term.domain(), Some("eql_v4.query_json_leaf"));
        assert!(needle(&term).is_object(), "{operator}");
    }
    let between = term(
        &keyset,
        &plan,
        "between_at",
        json!({"path": "$.visits[*].at", "low": "1", "high": "\"z\""}),
    )
    .await;
    assert!(matches!(between.operand(), Operand::Range { .. }));
    assert_eq!(between.domain(), Some("eql_v4.query_json_leaf"));

    let selector = term(&keyset, &plan, "selector", json!({"path": "$.name"})).await;
    assert_eq!(
        (selector.encoding(), selector.domain()),
        ("text", Some("text"))
    );
    let Operand::Text(selector) = selector.operand() else {
        panic!("a selector is text")
    };
    assert_eq!(tag(selector).len(), 16);

    let tokens = term(
        &keyset,
        &plan,
        "subtree",
        json!({"path": "$.visits[*].at", "wildcard_bound": 3}),
    )
    .await;
    assert_eq!(
        (tokens.encoding(), tokens.domain()),
        ("text_array", Some("text[]"))
    );
    let Operand::TextList(tokens) = tokens.operand() else {
        panic!("a subtree read is a text list")
    };
    assert_eq!(
        tokens.len(),
        3 + 1,
        "one token per element below the bound, and one past it that shows a longer array"
    );

    let children = term(&keyset, &plan, "children", json!({"path": "$.visits"})).await;
    let count = term(&keyset, &plan, "child_count", json!({"path": "$.visits"})).await;
    let selector = term(&keyset, &plan, "selector", json!({"path": "$.visits"})).await;
    assert_ne!(
        children.operand(),
        selector.operand(),
        "a node's token is not its selector"
    );
    assert_eq!(
        children.operand(),
        count.operand(),
        "both take the node's token"
    );
    assert!(matches!(children.operand(), Operand::Text(_)));
}

/// A field with no ordered path lists no ordering, and an ordering asked
/// of it is not answered. (Options on a target that takes none are
/// refused when the plan is built, `Reason::TargetOptions`: the record
/// module's plan tests.)
#[test]
fn the_orderings_follow_the_resolved_options() {
    let names = |plan: &record::Plan| -> Vec<&'static str> {
        dynamic::field_operators(plan, "profile", &Documents)
            .unwrap()
            .into_iter()
            .map(|(op, _)| op.name())
            .collect()
    };
    assert!(names(&plan()).contains(&"lt_at"));
    let unordered = plan_of(json!("JsonSearch"));
    assert_eq!(
        names(&unordered),
        [
            "contains",
            "contained_by",
            "eq_at",
            "selector",
            "subtree",
            "children",
            "child_count",
            "match"
        ]
    );
    let error = dynamic::check_query(
        &unordered,
        "profile",
        Op::LtAt,
        json_frame(&json!({"path": "$.age", "json": "1"})),
        &Documents,
    )
    .unwrap_err();
    assert_eq!(error.reason(), Some(Reason::OperatorNotAnswered));
}

/// Inputs refused before anything is derived, each with its own reason and
/// never a byte of the input; and the engine's own refusals of a path or a
/// value it cannot answer.
#[test]
fn malformed_inputs_are_refused_with_their_reason() {
    let plan = plan();
    let check = |operator: Op, input: Value| {
        dynamic::check_query(&plan, "profile", operator, json_frame(&input), &Documents)
    };
    // The data plan's reason, or for the engine's own refusals the index's
    // term error by name, so a refusal of another kind fails the row.
    let reason = |operator: Op, input: Value| -> String {
        let error = check(operator, input).unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
        match (&error, error.reason()) {
            (_, Some(reason)) => reason.as_str().to_owned(),
            (dynamic::Error::Cipher(stack_encrypt::Error::Term(term)), None) => {
                let name = format!("{term:?}");
                name.split(['(', ' ', '{'])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            }
            (other, None) => panic!("neither a reason nor a term error: {other:?}"),
        }
    };
    for (operator, input, want) in [
        (Op::Contains, json!({"needle": "{}"}), "json_input"),
        (Op::Contains, json!({"json": 1}), "json_input"),
        (Op::Contains, json!("{}"), "json_input"),
        (Op::EqAt, json!({"path": "$.a"}), "json_input"),
        (
            Op::BetweenAt,
            json!({"path": "$.age", "low": "1"}),
            "json_input",
        ),
        (
            Op::Subtree,
            json!({"path": "$.a", "wildcard_bound": "x"}),
            "json_input",
        ),
        (
            Op::Contains,
            json!({"json": r#"{"secret": 1, "secret": 2}"#}),
            "json_duplicate_key",
        ),
        (Op::Contains, json!({"json": r#"{"secret""#}), "json_syntax"),
        (
            Op::Contains,
            json!({"json": "99999999999999999999"}),
            "json_integer_range",
        ),
        (
            Op::EqAt,
            json!({"path": "$.a[2]", "json": "1"}),
            "json_path_position",
        ),
        (
            Op::LtAt,
            json!({"path": "$.visits[0].at", "json": "1"}),
            // A position on an ordering is the index's own refusal, named
            // by its term error.
            "JsonOrderingAtPosition",
        ),
        (
            Op::Selector,
            json!({"path": "$.a[0].b"}),
            "json_path_position",
        ),
        (
            Op::Children,
            json!({"path": "$.a[*]"}),
            "json_path_wildcard",
        ),
        (
            Op::ChildCount,
            json!({"path": "$.a[*].b"}),
            "json_path_wildcard",
        ),
        // The engine's own: a container at a path, a path the field does
        // not order, a value no ordering takes, a path that is not one.
        (
            Op::EqAt,
            json!({"path": "$.a", "json": r#"{"secret": 1}"#}),
            "JsonValueNotScalar",
        ),
        (
            Op::LtAt,
            json!({"path": "$.name", "json": "1"}),
            "JsonPathNotOrdered",
        ),
        (
            Op::GtAt,
            json!({"path": "$.age", "json": "true"}),
            "JsonLeafNotOrdered",
        ),
        (Op::Selector, json!({"path": "secret"}), "JsonPath"),
        // A path with more steps than a document has levels names no node,
        // and is refused before a document as deep is built.
        (
            Op::EqAt,
            json!({"path": format!("${}", ".a".repeat(50_000)), "json": "1"}),
            "JsonTooDeep",
        ),
        (
            Op::Selector,
            json!({"path": format!("${}", ".a".repeat(128))}),
            "JsonTooDeep",
        ),
    ] {
        assert_eq!(reason(operator, input.clone()), want, "{operator:?}");
    }
    for (operator, input) in [
        (Op::Contains, json!({"json": "[1, {\"a\": null}]"})),
        (Op::EqAt, json!({"path": "$.visits[*].at", "json": "1"})),
        (
            Op::BetweenAt,
            json!({"path": "$.age", "low": "1", "high": "2"}),
        ),
        (Op::Subtree, json!({"path": "$.visits[1]"})),
        (Op::ChildCount, json!({"path": "$.visits"})),
        // As many steps as a document has levels: the deepest path that
        // can name a node is not refused as too deep.
        (
            Op::Selector,
            json!({"path": format!("${}", ".a".repeat(127))}),
        ),
    ] {
        assert!(
            check(operator, input.clone()).is_ok(),
            "{operator:?} {input}"
        );
    }
}

/// Two documents read through the data path: `->` by selector, absence as
/// no value, a wildcard subtree per row, and rows refused against another
/// read's request or past the bound, each group opening on its own.
#[tokio::test]
async fn reads_open_against_the_request_that_prepared_them() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let plan = plan();
    let docs = [
        seal(
            &keyset,
            &plan,
            &json!({"name": "Alice", "age": 34, "visits": [{"at": 3}, {"at": 1, "where": "x"}]}),
        )
        .await,
        seal(&keyset, &plan, &json!({"name": "Bob", "visits": []})).await,
    ];

    let selector = |t: QueryTerm| match t.operand() {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    let name = selector(term(&keyset, &plan, "selector", json!({"path": "$.name"})).await);
    let age = selector(term(&keyset, &plan, "selector", json!({"path": "$.age"})).await);
    let names = open(
        &keyset,
        &plan,
        json!({"operation": "selector", "path": "$.name"}),
        docs.iter().map(|d| extracted(d, &name)).collect(),
    )
    .await
    .unwrap();
    assert_eq!(names, [vec![json!("Alice")], vec![json!("Bob")]]);
    let ages = open(
        &keyset,
        &plan,
        json!({"operation": "selector", "path": "$.age"}),
        docs.iter().map(|d| extracted(d, &age)).collect(),
    )
    .await
    .unwrap();
    assert_eq!(
        ages,
        [vec![json!(34)], vec![]],
        "absence is no value, not null"
    );

    let tokens = |t: QueryTerm| match t.operand() {
        Operand::TextList(list) => list.clone(),
        other => panic!("{other:?}"),
    };
    let ats = tokens(term(&keyset, &plan, "subtree", json!({"path": "$.visits[*].at"})).await);
    let read = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.visits[*].at"}),
        docs.iter().map(|d| subtree(d, &ats)).collect(),
    )
    .await
    .unwrap();
    assert_eq!(read, [vec![json!(3), json!(1)], vec![]]);

    // Rows opened against another read's request are refused: the
    // request, not the rows, says which path they are for.
    let wrong = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.name"}),
        vec![subtree(&docs[0], &ats)],
    )
    .await;
    assert!(
        matches!(wrong, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{wrong:?}"
    );
    let wrong = open(
        &keyset,
        &plan,
        json!({"operation": "selector", "path": "$.age"}),
        vec![extracted(&docs[0], &name)],
    )
    .await;
    assert!(
        matches!(wrong, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{wrong:?}"
    );

    // A wildcard read of an array longer than its bound fails rather than
    // open to part of the answer.
    let short = tokens(
        term(
            &keyset,
            &plan,
            "subtree",
            json!({"path": "$.visits[*].at", "wildcard_bound": 1}),
        )
        .await,
    );
    let truncated = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.visits[*].at", "wildcard_bound": 1}),
        vec![subtree(&docs[0], &short)],
    )
    .await;
    assert!(
        matches!(
            truncated,
            Err(stack_encrypt::Error::JsonWildcardTruncated { .. })
        ),
        "{truncated:?}"
    );
}

/// `children`: each entry `json_tree_children` returned for the token the
/// `children` operator derived opens on its own, one group each, against
/// the parent the request's path names; an entry of another parent is
/// refused.
#[tokio::test]
async fn a_child_opens_against_the_parent_its_request_names() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let plan = plan();
    let doc = seal(
        &keyset,
        &plan,
        &json!({"name": "Alice", "visits": [{"at": 3}, {"at": 1, "where": "x"}], "tags": ["a", "b"]}),
    )
    .await;
    let token = |t: QueryTerm| match t.operand() {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    let tags = token(term(&keyset, &plan, "children", json!({"path": "$.tags"})).await);
    let opened = open_children(
        &keyset,
        &plan,
        json!({"operation": "children", "path": "$.tags"}),
        children(&doc, &tags),
    )
    .await
    .unwrap();
    assert_eq!(
        opened,
        [
            vec![Opened::Element(0, json!("a"))],
            vec![Opened::Element(1, json!("b"))]
        ],
        "each element with its index, in position order"
    );
    let second = token(term(&keyset, &plan, "children", json!({"path": "$.visits[1]"})).await);
    let mut members: Vec<Opened> = open_children(
        &keyset,
        &plan,
        json!({"operation": "children", "path": "$.visits[1]"}),
        children(&doc, &second),
    )
    .await
    .unwrap()
    .into_iter()
    .flatten()
    .collect();
    // The members come back in their random ordinal order; each names
    // itself.
    members.sort_by_key(|child| format!("{child:?}"));
    assert_eq!(
        members,
        [
            Opened::Member("at".into(), json!(1)),
            Opened::Member("where".into(), json!("x"))
        ],
        "each member of the second visit, with its key"
    );
    let none = open_children(
        &keyset,
        &plan,
        json!({"operation": "children", "path": "$.tags"}),
        vec![vec![]],
    )
    .await
    .unwrap();
    assert_eq!(
        none,
        [Vec::<Opened>::new()],
        "a group with no entry opens to none"
    );

    // `$.tags`' elements answered for `$.visits[1]`'s members.
    let wrong = open_children(
        &keyset,
        &plan,
        json!({"operation": "children", "path": "$.visits[1]"}),
        children(&doc, &tags),
    )
    .await;
    assert!(
        matches!(wrong, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{wrong:?}"
    );
    // A container with children does not open on its own.
    let visits = token(term(&keyset, &plan, "children", json!({"path": "$.visits"})).await);
    let container = open_children(
        &keyset,
        &plan,
        json!({"operation": "children", "path": "$.visits"}),
        children(&doc, &visits),
    )
    .await;
    assert!(
        matches!(container, Err(stack_encrypt::Error::JsonNotALeaf)),
        "{container:?}"
    );
}

/// A read made with a credential sends that credential with its key
/// request. Each group of rows opens through the client, and the groups
/// are gathered into one call, which is made with the credential the call
/// was given.
#[tokio::test]
async fn a_read_opens_with_the_credential_of_the_call() {
    let cipher = StackCipher::builder()
        .kms(stack_kms::FakeCredentialKeySource::new())
        .init()
        .await
        .unwrap();
    let alice = || stack_kms::SecretToken::new("alice.jwt");
    let keyset = cipher.default_keyset();
    let plan = plan();
    let row = seal_pending(
        &keyset,
        &plan,
        &json!({"name": "Alice", "visits": [{"at": 3}]}),
    )
    .with_credential(alice())
    .await
    .unwrap();
    let doc = stored(&row, "profile");
    // The first call loads the default keyset, and then requests its key.
    assert_eq!(cipher.kms().credentials_seen(), ["alice.jwt"; 2]);

    let name = match term_pending(&keyset, &plan, "selector", &json!({"path": "$.name"}))
        .with_credential(alice())
        .await
        .unwrap()
        .operand()
    {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    let names = open_pending(
        &keyset,
        &plan,
        &json!({"operation": "selector", "path": "$.name"}),
        &vec![extracted(&doc, &name)],
    )
    .with_credential(alice())
    .await
    .unwrap();
    assert_eq!(opened_values(&names), [vec![json!("Alice")]]);

    let ats = match term_pending(
        &keyset,
        &plan,
        "subtree",
        &json!({"path": "$.visits[*].at"}),
    )
    .with_credential(alice())
    .await
    .unwrap()
    .operand()
    {
        Operand::TextList(tokens) => tokens.clone(),
        other => panic!("{other:?}"),
    };
    let opened = open_pending(
        &keyset,
        &plan,
        &json!({"operation": "subtree", "path": "$.visits[*].at"}),
        &vec![subtree(&doc, &ats)],
    )
    .with_credential(alice())
    .await
    .unwrap();
    assert_eq!(opened_values(&opened), [vec![json!(3)]]);

    // The keyset's load, then the seal and the two reads: one key request
    // each. The two query terms are derived locally, and request nothing.
    assert_eq!(cipher.kms().credentials_seen(), ["alice.jwt"; 4]);
}

/// One key store behind several ciphers, as several processes share one
/// ZeroKMS. It takes a credential with each call, so each cipher over it
/// starts with no keyset loaded.
#[derive(Clone)]
struct Shared(std::sync::Arc<stack_kms::FakeCredentialKeySource>);

impl Shared {
    fn new() -> Self {
        Self(std::sync::Arc::new(
            stack_kms::FakeCredentialKeySource::new(),
        ))
    }

    /// How many requests were made so far.
    fn requests(&self) -> usize {
        self.0.credentials_seen().len()
    }

    async fn cipher(&self) -> StackCipher<Shared> {
        StackCipher::builder()
            .kms(self.clone())
            .init()
            .await
            .unwrap()
    }
}

impl stack_kms::KeySourceKind for Shared {
    type Kind = stack_kms::CredentialPerCall;
}

impl stack_kms::CredentialKeySource for Shared {
    async fn generate_keys_with_credential(
        &self,
        credential: &stack_kms::SecretToken,
        payloads: Vec<stack_kms::GenerateKeyPayload<'_>>,
        keyset_id: Option<uuid::Uuid>,
        context: Option<std::borrow::Cow<'_, stack_kms::UnverifiedContext>>,
    ) -> Result<Vec<stack_kms::DataKeyWithTag>, stack_kms::Error> {
        self.0
            .generate_keys_with_credential(credential, payloads, keyset_id, context)
            .await
    }

    async fn retrieve_keys_with_credential(
        &self,
        credential: &stack_kms::SecretToken,
        payloads: Vec<stack_kms::RetrieveKeyPayload<'_>>,
        keyset_id: Option<uuid::Uuid>,
        context: Option<&stack_kms::UnverifiedContext>,
    ) -> Result<Vec<stack_kms::DataKey>, stack_kms::Error> {
        self.0
            .retrieve_keys_with_credential(credential, payloads, keyset_id, context)
            .await
    }

    async fn load_index_key_with_credential(
        &self,
        credential: &stack_kms::SecretToken,
        keyset_id: Option<stack_kms::IdentifiedBy>,
    ) -> Result<(uuid::Uuid, stack_kms::IndexKey), stack_kms::Error> {
        self.0
            .load_index_key_with_credential(credential, keyset_id)
            .await
    }
}

/// A query operand built through a default keyset that the cipher has not
/// loaded yet is derived when it is awaited, which loads the keyset. It is
/// the operand a loaded keyset derives: a selector, a path's token, a
/// read's tokens, and an element match.
#[tokio::test]
async fn query_operands_built_before_the_keyset_is_loaded_match_those_built_after() {
    let store = Shared::new();
    let credential = || stack_kms::SecretToken::new("alice.jwt");
    let plan = plan();
    let inputs = [
        ("selector", json!({"path": "$.name"})),
        ("children", json!({"path": "$.visits"})),
        ("subtree", json!({"path": "$.visits[*].at"})),
        (
            "element_match",
            json!({
                "path": "$.visits[*]",
                "wildcard_bound": 2,
                "predicates": [{"member": "at", "op": "gte", "json": "3"}]
            }),
        ),
    ];

    // A cipher that has loaded its keyset derives each operand at once.
    let loaded = store.cipher().await;
    let loaded = loaded.default_keyset();
    let _ = loaded
        .keyset_id()
        .with_credential(credential())
        .await
        .unwrap();

    for (operator, input) in inputs {
        // A cipher of its own for each, so each operand is the first call.
        let cipher = store.cipher().await;
        let keyset = cipher.default_keyset();
        let before = store.requests();
        let pending = term_pending(&keyset, &plan, operator, &input);
        assert_eq!(
            store.requests(),
            before,
            "{operator}: building asks nothing"
        );
        let early = pending.with_credential(credential()).await.unwrap();
        assert_eq!(
            store.requests(),
            before + 1,
            "{operator}: awaiting loads the keyset, and requests no key"
        );

        let late = term_pending(&loaded, &plan, operator, &input)
            .with_credential(credential())
            .await
            .unwrap();
        assert_eq!(early.encoding(), late.encoding(), "{operator}");
        match (early.operand(), late.operand()) {
            (Operand::Text(early), Operand::Text(late)) => assert_eq!(early, late, "{operator}"),
            (Operand::TextList(early), Operand::TextList(late)) => {
                assert_eq!(early, late, "{operator}")
            }
            // An element match holds its members' terms beside the read's
            // tokens. The tokens are derived from the path alone.
            (Operand::One(early), Operand::One(late)) => {
                let tokens = |bytes: &[u8]| {
                    serde_json::from_slice::<Value>(bytes).unwrap()["m"][0]["t"].clone()
                };
                assert_eq!(tokens(early), tokens(late), "{operator}");
                assert!(tokens(early).is_array(), "{operator}");
            }
            (early, late) => panic!("{operator}: {early:?} and {late:?}"),
        }
    }
}

/// A read opens its rows with a key derived under the keyset's index key,
/// and its key requests are built from that key. Through a keyset that
/// the cipher has not loaded yet, the read is built when it is awaited: it
/// loads the keyset, and then requests its key. It merges with other
/// calls like any read, and the merged call is built when it is awaited.
#[tokio::test]
async fn a_read_built_before_the_keyset_is_loaded_opens_when_it_is_awaited() {
    let store = Shared::new();
    let credential = || stack_kms::SecretToken::new("alice.jwt");
    let plan = plan();
    let document = json!({"name": "Alice", "visits": [{"at": 3}]});

    // One process seals a document and prepares two reads of it.
    let writer = store.cipher().await;
    let writer = writer.default_keyset();
    let row = seal_pending(&writer, &plan, &document)
        .with_credential(credential())
        .await
        .unwrap();
    let doc = stored(&row, "profile");
    let name = match term_pending(&writer, &plan, "selector", &json!({"path": "$.name"}))
        .with_credential(credential())
        .await
        .unwrap()
        .operand()
    {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    let ats = match term_pending(
        &writer,
        &plan,
        "subtree",
        &json!({"path": "$.visits[*].at"}),
    )
    .with_credential(credential())
    .await
    .unwrap()
    .operand()
    {
        Operand::TextList(tokens) => tokens.clone(),
        other => panic!("{other:?}"),
    };
    let selector_read = || {
        (
            json!({"operation": "selector", "path": "$.name"}),
            vec![extracted(&doc, &name)],
        )
    };
    let subtree_read = || {
        (
            json!({"operation": "subtree", "path": "$.visits[*].at"}),
            vec![subtree(&doc, &ats)],
        )
    };

    // Another process, which has loaded no keyset, opens each read.
    for (read, expected) in [
        (selector_read(), json!("Alice")),
        (subtree_read(), json!(3)),
    ] {
        let cipher = store.cipher().await;
        let keyset = cipher.default_keyset();
        let before = store.requests();
        let (request, groups) = read;
        let pending = open_pending(&keyset, &plan, &request, &groups);
        assert_eq!(store.requests(), before, "building asks nothing");
        let opened = pending.with_credential(credential()).await.unwrap();
        assert_eq!(
            store.requests(),
            before + 2,
            "the keyset's load, then the data key"
        );
        assert_eq!(opened_values(&opened), [vec![expected]]);
    }

    // Rows that are not a read's are still refused at once, by the call
    // itself, before any pending exists: here a selector group of two.
    let cipher = store.cipher().await;
    let keyset = cipher.default_keyset();
    let (request, _) = selector_read();
    let two_rows = vec![extracted(&doc, &name), extracted(&doc, &name)]
        .into_iter()
        .flatten()
        .collect::<Vec<String>>();
    let refused = dynamic::json_open(
        &keyset,
        &plan,
        "profile",
        json_frame(&request),
        frame(vec![two_rows]),
        &Documents,
    );
    assert!(
        matches!(refused, Err(dynamic::Error::Source { .. })),
        "{:?}",
        refused.map(|_| ())
    );

    // Merged with another call before it is built: one load, then one
    // request for the data keys of both reads.
    let cipher = store.cipher().await;
    let keyset = cipher.default_keyset();
    let before = store.requests();
    let open = |read: (Value, Vec<Vec<String>>)| open_pending(&keyset, &plan, &read.0, &read.1);
    let merged = open(selector_read()).zip(open(subtree_read()));
    assert_eq!(store.requests(), before, "merging asks nothing");
    let (names, visits) = merged.with_credential(credential()).await.unwrap();
    assert_eq!(opened_values(&names), [vec![json!("Alice")]]);
    assert_eq!(opened_values(&visits), [vec![json!(3)]]);
    assert_eq!(
        store.requests(),
        before + 2,
        "the keyset's load, then one request for both reads' data keys"
    );

    // The same in a column, on a cipher of its own, beside a read of a
    // keyset selected by name on a third.
    let cipher = store.cipher().await;
    let keyset = cipher.default_keyset();
    let open = |read: (Value, Vec<Vec<String>>)| open_pending(&keyset, &plan, &read.0, &read.1);
    let gathered = Pending::all(&keyset, vec![open(selector_read()), open(subtree_read())])
        .with_credential(credential())
        .await
        .unwrap();
    let gathered: Vec<_> = gathered.iter().map(opened_values).collect();
    assert_eq!(gathered, [[vec![json!("Alice")]], [vec![json!(3)]]]);
}

/// A read through a keyset selected by name, which no call has loaded, is
/// built when it is awaited too.
#[tokio::test]
async fn a_read_through_a_selected_keyset_is_built_when_it_is_awaited() {
    let (cipher, _, _) = common::counting_cipher().await;
    let tenant = || cipher.keyset(stack_kms::IdentifiedBy::Name("tenant".to_string().into()));
    let plan = plan();
    let doc = seal(
        &tenant(),
        &plan,
        &json!({"name": "Alice", "visits": [{"at": 3}]}),
    )
    .await;
    let name = match term(&tenant(), &plan, "selector", json!({"path": "$.name"}))
        .await
        .operand()
    {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };

    // A second cipher over its own key store has not loaded the keyset.
    let (other, _, _) = common::counting_cipher().await;
    let early = other.keyset(stack_kms::IdentifiedBy::Name("tenant".to_string().into()));
    let pending = open_pending(
        &early,
        &plan,
        &json!({"operation": "selector", "path": "$.name"}),
        &vec![extracted(&doc, &name)],
    );
    // Its key store never minted the document's key, so the read is
    // refused at the key request. It was built: the refusal is the key's.
    assert!(pending.await.is_err());

    let opened = open(
        &tenant(),
        &plan,
        json!({"operation": "selector", "path": "$.name"}),
        vec![extracted(&doc, &name)],
    )
    .await
    .unwrap();
    assert_eq!(opened, [vec![json!("Alice")]]);
}

#[tokio::test]
async fn rows_that_are_not_the_reads_are_refused() {
    let (cipher, _, retrieves) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let other_keyset = cipher.keyset(stack_kms::IdentifiedBy::Name("other".to_string().into()));
    let plan = plan();
    let document = json!({"name": "Alice", "age": 34, "visits": [{"at": 3}]});
    let mine = seal(&keyset, &plan, &document).await;
    let theirs = seal(&other_keyset, &plan, &document).await;
    let text = |t: QueryTerm| match t.operand() {
        Operand::Text(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    let list = |t: QueryTerm| match t.operand() {
        Operand::TextList(list) => list.clone(),
        other => panic!("{other:?}"),
    };

    // Another keyset's document: its selectors are not this keyset's, so
    // no row is the one asked for, and nothing is retrieved.
    let name = text(term(&keyset, &plan, "selector", json!({"path": "$.name"})).await);
    let their_name = text(term(&other_keyset, &plan, "selector", json!({"path": "$.name"})).await);
    let before = retrieves.load(std::sync::atomic::Ordering::SeqCst);
    let refused = open(
        &keyset,
        &plan,
        json!({"operation": "selector", "path": "$.name"}),
        vec![extracted(&theirs, &their_name)],
    )
    .await;
    assert!(
        matches!(refused, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{refused:?}"
    );
    let visits = list(term(&keyset, &plan, "subtree", json!({"path": "$.visits"})).await);
    let their_visits =
        list(term(&other_keyset, &plan, "subtree", json!({"path": "$.visits"})).await);
    let refused = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.visits"}),
        vec![subtree(&theirs, &their_visits)],
    )
    .await;
    // Rows the key's tokens do match, but under a header naming another
    // keyset: the read opens through its own keyset alone.
    assert!(
        matches!(refused, Err(stack_encrypt::Error::ForeignKeyset { .. })),
        "{refused:?}"
    );
    assert_eq!(
        retrieves.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "another keyset's rows are refused before any key is retrieved"
    );

    // An entry of another field of the plan, under another column: the
    // selector is derived under this field's column, so it is not the
    // one asked for.
    let two = record::Plan::from_frame_with(
        (dynamic::frame::serde::to_vec(&json!({
            "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                        "target": {"name": "JsonSearch", "options": {"ordered": ["$.age"]}}},
            "prefs": {"context": ["users", "prefs"], "type": "json", "null": "sql",
                      "target": "JsonSearch"}
        }))
        .unwrap())
        .as_protected_ref(),
        &Documents,
    )
    .unwrap();
    let text_of = document.to_string();
    let row = record::encrypt_with(
        &keyset,
        frame(BTreeMap::from([("prefs", text_of.as_str())])),
        &two,
        &Documents,
    )
    .unwrap()
    .await
    .unwrap();
    let prefs = stored(&row, "prefs");
    let prefs_name = text(
        dynamic::query_term(
            &keyset,
            &two,
            "prefs",
            Op::Selector,
            json_frame(&json!({"path": "$.name"})),
            &Documents,
        )
        .unwrap()
        .await
        .unwrap(),
    );
    assert_ne!(prefs_name, name, "a selector is the column's");
    let refused = open(
        &keyset,
        &plan,
        json!({"operation": "selector", "path": "$.name"}),
        vec![extracted(&prefs, &prefs_name)],
    )
    .await;
    assert!(
        matches!(refused, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{refused:?}"
    );

    // A selector read's row handed over as a subtree read's: the entry
    // `->` returns for a leaf is the node a subtree read of the same path
    // names, so it opens to the same value, and under another path's
    // subtree read it is refused. A subtree read's rows of a container
    // handed over as a selector read's are more than the one entry `->`
    // returns, and are refused before anything is derived.
    let same = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.name"}),
        vec![extracted(&mine, &name)],
    )
    .await
    .unwrap();
    assert_eq!(same, [vec![json!("Alice")]]);
    let refused = open(
        &keyset,
        &plan,
        json!({"operation": "subtree", "path": "$.age"}),
        vec![extracted(&mine, &name)],
    )
    .await;
    assert!(
        matches!(refused, Err(stack_encrypt::Error::JsonWrongEntry { .. })),
        "{refused:?}"
    );
    let rows = subtree(&mine, &visits);
    assert!(rows.len() > 1, "a container and its members");
    let refused = dynamic::json_open(
        &keyset,
        &plan,
        "profile",
        json_frame(&json!({"operation": "selector", "path": "$.visits"})),
        frame(vec![rows]),
        &Documents,
    );
    assert_eq!(
        refused.err().and_then(|error| error.reason()),
        Some(Reason::JsonInput),
        "a subtree read's rows as a selector read's"
    );
}

/// A read's request and rows are checked before anything is derived.
#[test]
fn a_malformed_read_is_refused_before_any_key() {
    let plan = plan();
    let check = |request: Value, rows: Value| {
        dynamic::check_json_open(
            &plan,
            "profile",
            json_frame(&request),
            json_frame(&rows),
            &Documents,
        )
    };
    let refused = |request: Value, rows: Value| {
        let error = check(request.clone(), rows).unwrap_err();
        match error.reason() {
            Some(reason) => {
                assert_eq!(error.field(), Some("profile"), "{request}");
                reason.as_str()
            }
            None => "engine",
        }
    };
    assert!(check(
        json!({"operation": "selector", "path": "$.a"}),
        json!([[], []])
    )
    .is_ok());
    assert!(check(
        json!({"operation": "subtree", "path": "$.a[*]", "wildcard_bound": 2}),
        json!([[]])
    )
    .is_ok());
    for (request, rows, want) in [
        (
            json!({"operation": "contains", "path": "$.a"}),
            json!([]),
            "json_input",
        ),
        (
            json!({"operation": "nope", "path": "$.a"}),
            json!([]),
            "json_input",
        ),
        (
            json!({"operation": "selector", "path": "$.a", "wildcard_bound": 2}),
            json!([]),
            "json_input",
        ),
        (json!({"path": "$.a"}), json!([]), "json_input"),
        (
            json!({"operation": "selector", "path": "$.a"}),
            json!([["not an entry"]]),
            "json_input",
        ),
        (
            json!({"operation": "selector", "path": "$.a"}),
            json!({"rows": 1}),
            "json_input",
        ),
        (
            json!({"operation": "selector", "path": "$.a[1]"}),
            json!([]),
            "json_path_position",
        ),
        (
            json!({"operation": "subtree", "path": "secret"}),
            json!([]),
            "engine",
        ),
        (
            json!({"operation": "children", "path": "$.a", "wildcard_bound": 2}),
            json!([]),
            "json_input",
        ),
        (
            json!({"operation": "children", "path": "$.a[*]"}),
            json!([]),
            "json_path_wildcard",
        ),
        (
            json!({"operation": "child_count", "path": "$.a"}),
            json!([]),
            "json_input",
        ),
    ] {
        assert_eq!(refused(request.clone(), rows), want, "{request}");
    }

    // A selector group holds one entry or none: `->` returns one. So does
    // a child's: one entry `json_tree_children` returned.
    // An entry as the SQL returns it, with the header (version 1, no tag)
    // and the slot grafted: it parses, and nothing here opens it.
    let entry = json!({
        "s": "AAAAAAAAAAAAAAAAAAAAAA==",
        "c": "AA==",
        "x": "AAAAAAAAAAA=",
        "h": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "j": 1,
    })
    .to_string();
    for operation in ["selector", "children"] {
        let request = json!({"operation": operation, "path": "$.a"});
        assert!(
            check(request.clone(), json!([[entry.clone()]])).is_ok(),
            "{operation}: one entry"
        );
        assert_eq!(
            refused(request, json!([[entry.clone(), entry.clone()]])),
            "json_input",
            "{operation}: two entries in one group"
        );
    }
    assert!(
        check(
            json!({"operation": "subtree", "path": "$.a"}),
            json!([[entry.clone(), entry]])
        )
        .is_ok(),
        "a subtree group holds many rows"
    );

    // A field that does not store a document has no reads.
    let wire =
        json!({"email": {"context": ["users", "email"], "type": "string", "outputs": ["c"]}});
    let scalar = record::Plan::from_frame_with(
        dynamic::frame::serde::to_vec(&wire)
            .unwrap()
            .as_protected_ref(),
        &Documents,
    )
    .unwrap();
    let error = dynamic::check_json_open(
        &scalar,
        "email",
        json_frame(&json!({"operation": "selector", "path": "$.a"})),
        json_frame(&json!([])),
        &Documents,
    )
    .unwrap_err();
    assert_eq!(error.reason(), Some(Reason::OperatorNotAnswered));
}

/// `element_match`: a predicate on one element of an array, its operand the
/// members' subtree reads and their bounds, as the `subtree` operator and
/// the orderings derive them. `json_tree_element_match` is modelled over
/// the rows `eql_simulator::json_tree_subtree` returns, as the subtree tests
/// model `json_tree_subtree`; `packages/eql/tests/encryption` runs the SQL.
mod element_match {
    use super::*;

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestCaseError, TestRunner};

    /// `profile`, ordering a contact's `relationship`, `calls`,
    /// `address.postcode` and `["first name"]`, but not its `note`.
    fn contacts() -> record::Plan {
        plan_of(json!({
            "name": "JsonSearch",
            "options": {"ordered": [
                "$.contacts[*].relationship",
                "$.contacts[*].calls",
                "$.contacts[*].address.postcode",
                "$.contacts[*][\"first name\"]",
            ]}
        }))
    }

    fn input(bound: u32, predicates: Value) -> Value {
        json!({"path": "$.contacts[*]", "wildcard_bound": bound, "predicates": predicates})
    }

    /// The operand's JSON, `eql_v4.query_json_elements`.
    async fn operand<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &record::Plan,
        input: Value,
    ) -> Value {
        let term = term(keyset, plan, "element_match", input).await;
        assert_eq!(term.encoding(), "eql", "an EQL operand");
        assert_eq!(
            term.domain(),
            Some("eql_v4.query_json_elements"),
            "bound as the target's element predicate domain"
        );
        match term.operand() {
            Operand::One(bytes) => serde_json::from_slice(bytes).unwrap(),
            other => panic!("one operand, got {other:?}"),
        }
    }

    /// The one leaf operand an ordering at `path` derives for `json`.
    async fn leaf<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &record::Plan,
        operator: &str,
        path: &str,
        json: &str,
    ) -> Value {
        let term = term(keyset, plan, operator, json!({"path": path, "json": json})).await;
        match term.operand() {
            Operand::One(bytes) => serde_json::from_slice(bytes).unwrap(),
            other => panic!("{operator}: {other:?}"),
        }
    }

    /// The tokens a `subtree` read of `path` at `bound` sends.
    async fn tokens<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &record::Plan,
        path: &str,
        bound: u32,
    ) -> Value {
        let term = term(
            keyset,
            plan,
            "subtree",
            json!({"path": path, "wildcard_bound": bound}),
        )
        .await;
        match term.operand() {
            Operand::TextList(tokens) => json!(tokens),
            other => panic!("{other:?}"),
        }
    }

    /// What `json_tree_element_match(doc, operand)` answers: whether one
    /// `k` has, for every member, the node its `k`-th token names at the
    /// member's selector and inside its bounds, compared as the SQL
    /// compares ordering terms (bytes); or `None` where a token names a
    /// node at another selector, a probe's hit, which the SQL raises on.
    pub(super) fn element_match(doc: &JsonDocument, operand: &Value) -> Option<bool> {
        let members = operand["m"].as_array().unwrap();
        let width = members[0]["t"].as_array().unwrap().len();
        let term = |leaf: &Value| Base64::decode_vec(leaf["op"].as_str().unwrap()).unwrap();
        let mut truncated = false;
        let mut matched = false;
        for k in 0..width {
            let mut all = true;
            for member in members {
                let bounds: Vec<(&str, &Value)> = ["gt", "gte", "lt", "lte"]
                    .into_iter()
                    .filter_map(|key| member.get(key).map(|leaf| (key, leaf)))
                    .collect();
                let selector = tag(bounds[0].1["s"].as_str().unwrap());
                let token = tag(member["t"][k].as_str().unwrap());
                let Some((j, entry, _)) = eql_simulator::json_tree_subtree(doc, &[token])
                    .into_iter()
                    .next()
                else {
                    all = false;
                    continue;
                };
                if entry.selector() != &selector {
                    truncated = true;
                    all = false;
                    continue;
                }
                let node = serde_json::to_value(eql_simulator::entry_row(doc, j).unwrap()).unwrap();
                if node.get("op").is_none() {
                    all = false;
                    continue;
                }
                let stored = term(&node);
                all &= bounds.iter().all(|(key, leaf)| {
                    let bound = term(leaf);
                    match *key {
                        "gt" => stored > bound,
                        "gte" => stored >= bound,
                        "lt" => stored < bound,
                        _ => stored <= bound,
                    }
                });
            }
            matched |= all;
        }
        (!truncated).then_some(matched)
    }

    mod given_a_predicate_per_comparison {
        use super::*;

        /// Each `op` derives the bound the ordering of the same name
        /// derives, under its own key; `eq` is `gte` and `lte` at one
        /// value, and `between` is `between_at`'s two.
        #[tokio::test]
        async fn each_bound_is_the_orderings_leaf_operand() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = contacts();
            let calls = "$.contacts[*].calls";
            let operand = operand(
                &keyset,
                &plan,
                input(
                    2,
                    json!([
                        {"member": "calls", "op": "eq", "json": "5"},
                        {"member": "calls", "op": "lt", "json": "5"},
                        {"member": "calls", "op": "lte", "json": "5"},
                        {"member": "calls", "op": "gt", "json": "5"},
                        {"member": "calls", "op": "gte", "json": "5"},
                        {"member": "calls", "op": "between", "low": "1", "high": "9"},
                    ]),
                ),
            )
            .await;
            let m = operand["m"].as_array().unwrap();
            assert_eq!(m.len(), 6, "one member per predicate: {operand}");
            let at_five = leaf(&keyset, &plan, "gte_at", calls, "5").await;
            assert_eq!(
                leaf(&keyset, &plan, "lt_at", calls, "5").await,
                at_five,
                "a leaf operand is one term, whichever ordering asks"
            );
            let keys = |member: &Value| -> Vec<String> {
                member.as_object().unwrap().keys().cloned().collect()
            };
            assert_eq!(keys(&m[0]), ["gte", "lte", "t"], "eq: {}", m[0]);
            assert_eq!(m[0]["gte"], at_five, "eq's low bound is the value's");
            assert_eq!(m[0]["lte"], m[0]["gte"], "eq is lo = hi");
            for (member, key) in [(&m[1], "lt"), (&m[2], "lte"), (&m[3], "gt"), (&m[4], "gte")] {
                assert_eq!(keys(member), [key, "t"], "{member}");
                assert_eq!(member[key], at_five, "{key}: the value's leaf operand");
            }
            let between = term(
                &keyset,
                &plan,
                "between_at",
                json!({"path": calls, "low": "1", "high": "9"}),
            )
            .await;
            let Operand::Range { lo, hi } = between.operand() else {
                panic!("between_at is a range")
            };
            let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
            assert_eq!(keys(&m[5]), ["gte", "lte", "t"], "between: {}", m[5]);
            assert_eq!(m[5]["gte"], json(lo), "between's low bound is between_at's");
            assert_eq!(
                m[5]["lte"],
                json(hi),
                "between's high bound is between_at's"
            );
            assert_ne!(m[5]["gte"], m[5]["lte"], "two values, two terms");
        }

        /// Every member's tokens are the `subtree` read of its full path at
        /// the bound, the default bound when the input names none: one per
        /// element below it, then the probe, the element at the bound
        /// itself, which every member shares.
        #[tokio::test]
        async fn each_member_reads_its_full_path_and_ends_with_the_probe() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = contacts();
            let read = operand(
                &keyset,
                &plan,
                input(
                    3,
                    json!([
                        {"member": "relationship", "op": "eq", "json": "\"Sibling\""},
                        {"member": "address.postcode", "op": "gte", "json": "3000"},
                        {"member": "[\"first name\"]", "op": "lt", "json": "\"M\""},
                    ]),
                ),
            )
            .await;
            let m = read["m"].as_array().unwrap();
            for (member, path) in [
                (&m[0], "$.contacts[*].relationship"),
                (&m[1], "$.contacts[*].address.postcode"),
                (&m[2], "$.contacts[*][\"first name\"]"),
            ] {
                assert_eq!(
                    member["t"],
                    tokens(&keyset, &plan, path, 3).await,
                    "{path}: the subtree read's tokens"
                );
                assert_eq!(member["t"].as_array().unwrap().len(), 3 + 1, "{path}");
            }
            assert_eq!(m[0]["t"][3], m[1]["t"][3], "the probe is the element's");
            assert_eq!(m[0]["t"][3], m[2]["t"][3], "the probe is the element's");
            assert_ne!(m[0]["t"][0], m[1]["t"][0], "a field's token is its own");

            let defaulted = operand(
                &keyset,
                &plan,
                json!({"path": "$.contacts[*]", "predicates": [
                    {"member": "calls", "op": "gt", "json": "1"}
                ]}),
            )
            .await;
            assert_eq!(
                defaulted["m"][0]["t"],
                tokens(&keyset, &plan, "$.contacts[*].calls", 64).await,
                "no bound named is the subtree read's default"
            );
        }
    }

    mod given_documents {
        use super::*;

        fn sibling_with_more_than_five_calls(bound: u32) -> Value {
            input(
                bound,
                json!([
                    {"member": "relationship", "op": "eq", "json": "\"Sibling\""},
                    {"member": "calls", "op": "gt", "json": "5"},
                ]),
            )
        }

        /// A Sibling with more than five calls. Two contacts each matching
        /// half of it are not a match, one matching both is, and an array
        /// longer than the bound is the probe's hit, not an answer.
        #[tokio::test]
        async fn one_element_must_satisfy_every_member() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = contacts();
            let operand = operand(&keyset, &plan, sibling_with_more_than_five_calls(2)).await;
            for (document, want, why) in [
                (
                    json!({"contacts": [
                        {"relationship": "Sibling", "calls": 3},
                        {"relationship": "Friend", "calls": 7}
                    ]}),
                    Some(false),
                    "each half in another element",
                ),
                (
                    json!({"contacts": [
                        {"relationship": "Friend", "calls": 9},
                        {"relationship": "Sibling", "calls": 7}
                    ]}),
                    Some(true),
                    "both halves in the second element",
                ),
                (
                    json!({"contacts": [{"relationship": "Sibling"}, {"calls": 8}]}),
                    Some(false),
                    "a field absent from an element satisfies none of its bounds",
                ),
                (json!({"contacts": []}), Some(false), "no element"),
                (json!({"other": 1}), Some(false), "no array"),
                (
                    json!({"contacts": [
                        {"relationship": "Friend", "calls": 1},
                        {"relationship": "Friend", "calls": 1},
                        {"relationship": "Sibling", "calls": 9}
                    ]}),
                    None,
                    "three elements past a bound of two: the probe names a node",
                ),
            ] {
                let doc = seal(&keyset, &plan, &document).await;
                assert_eq!(element_match(&doc, &operand), want, "{why}: {document}");
            }
        }

        /// Against plaintext jsonpath over random arrays: within the bound
        /// the operand answers `exists($.contacts[*] ? (@.relationship ==
        /// $r && @.calls <op> $n))`, and past it the probe names a node.
        #[test]
        fn answers_as_the_jsonpath_over_the_plaintext() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let cipher = runtime.block_on(common::stack_cipher());
            let keyset = cipher.default_keyset();
            let plan = contacts();
            let bound = 3u32;
            let names = ["Sibling", "Friend", "Parent"];
            let contact = (0..names.len(), proptest::option::of(0u64..8));
            let ops = prop::sample::select(vec!["eq", "lt", "lte", "gt", "gte", "between"]);
            let strategy = (
                prop::collection::vec(contact, 0..=4),
                0..names.len(),
                ops,
                0u64..8,
                0u64..8,
            );
            let mut runner = TestRunner::new(Config {
                cases: 48,
                ..Config::default()
            });
            runner
                .run(&strategy, |(contacts, wanted, op, n, m)| {
                    let document = json!({"contacts": contacts
                        .iter()
                        .map(|(name, calls)| match calls {
                            Some(calls) => json!({"relationship": names[*name], "calls": calls}),
                            None => json!({"relationship": names[*name]}),
                        })
                        .collect::<Vec<_>>()});
                    let (low, high) = (n.min(m), n.max(m));
                    let calls = match op {
                        "between" => json!({
                            "member": "calls", "op": op,
                            "low": low.to_string(), "high": high.to_string()
                        }),
                        _ => json!({"member": "calls", "op": op, "json": n.to_string()}),
                    };
                    let predicates = json!([
                        {"member": "relationship", "op": "eq", "json": json!(names[wanted]).to_string()},
                        calls,
                    ]);
                    let (doc, operand) = runtime.block_on(async {
                        (
                            seal(&keyset, &plan, &document).await,
                            operand(&keyset, &plan, input(bound, predicates)).await,
                        )
                    });
                    let holds = |calls: u64| match op {
                        "eq" => calls == n,
                        "lt" => calls < n,
                        "lte" => calls <= n,
                        "gt" => calls > n,
                        "gte" => calls >= n,
                        _ => (low..=high).contains(&calls),
                    };
                    let within = contacts.len() <= usize::try_from(bound).unwrap();
                    let want = within.then(|| {
                        contacts
                            .iter()
                            .any(|(name, calls)| *name == wanted && calls.is_some_and(holds))
                    });
                    let got = element_match(&doc, &operand);
                    if got != want {
                        return Err(TestCaseError::fail(format!(
                            "{document} {op} {n} {m}: got {got:?}, want {want:?}"
                        )));
                    }
                    Ok(())
                })
                .unwrap();
        }
    }

    mod given_an_input_it_cannot_answer {
        use super::*;

        /// The refusals made before anything is derived, each by its
        /// reason, or the index's term error by name.
        #[test]
        fn is_refused_with_its_reason() {
            let plan = contacts();
            let check = |input: &Value| {
                dynamic::check_query(
                    &plan,
                    "profile",
                    Op::ElementMatch,
                    json_frame(input),
                    &Documents,
                )
            };
            let reason = |input: &Value| -> String {
                let error = check(input).unwrap_err();
                match (&error, error.reason()) {
                    (_, Some(reason)) => reason.as_str().to_owned(),
                    (dynamic::Error::Cipher(stack_encrypt::Error::Term(term)), None) => {
                        format!("{term:?}")
                            .split(['(', ' ', '{'])
                            .next()
                            .unwrap_or_default()
                            .to_owned()
                    }
                    (other, None) => panic!("neither a reason nor a term error: {other:?}"),
                }
            };
            let calls = |op: &str| json!([{"member": "calls", "op": op, "json": "1"}]);
            let one = |predicate: Value| input(2, json!([predicate]));
            let deep_member = |steps: usize| {
                one(json!({"member": vec!["a"; steps].join("."), "op": "gt", "json": "1"}))
            };
            for (input, want) in [
                (input(2, json!([])), "json_no_predicates"),
                (
                    json!({"path": "$.contacts", "predicates": calls("gt")}),
                    "json_path_no_wildcard",
                ),
                (
                    json!({"path": "$.contacts[0]", "predicates": calls("gt")}),
                    "json_path_no_wildcard",
                ),
                (
                    json!({"path": "$.contacts[1].tags[*]", "predicates": calls("gt")}),
                    "JsonOrderingAtPosition",
                ),
                (
                    one(json!({"member": "note", "op": "eq", "json": "\"x\""})),
                    "JsonPathNotOrdered",
                ),
                (
                    one(json!({"member": "address", "op": "gt", "json": "1"})),
                    "JsonPathNotOrdered",
                ),
                (
                    one(json!({"member": "address[0].postcode", "op": "gt", "json": "1"})),
                    "JsonOrderingAtPosition",
                ),
                (
                    one(json!({"member": "phones[*]", "op": "gt", "json": "1"})),
                    "json_path_wildcard",
                ),
                (input(2, calls("ne")), "json_unknown_predicate_op"),
                (input(2, calls("between_at")), "json_unknown_predicate_op"),
                (input(0, calls("gt")), "json_wildcard_bound_zero"),
                (one(json!({"member": "calls", "op": "gt"})), "json_input"),
                (
                    one(json!({"member": "calls", "op": "eq", "low": "1", "high": "2"})),
                    "json_input",
                ),
                (
                    one(json!({"member": "calls", "op": "gt", "json": "1", "low": "1"})),
                    "json_input",
                ),
                (
                    one(json!({"member": "calls", "op": "gt", "json": "1", "high": "1"})),
                    "json_input",
                ),
                (
                    one(json!({"member": "calls", "op": "between", "low": "1"})),
                    "json_input",
                ),
                (
                    one(json!({"member": "calls", "op": "between", "high": "1"})),
                    "json_input",
                ),
                (
                    one(
                        json!({"member": "calls", "op": "between", "json": "1", "low": "1", "high": "2"}),
                    ),
                    "json_input",
                ),
                (
                    one(json!({"member": "calls", "op": "gt", "json": "1", "extra": 1})),
                    "json_input",
                ),
                (json!({"path": "$.contacts[*]"}), "json_input"),
                (
                    one(json!({"member": "calls", "op": "eq", "json": "true"})),
                    "JsonLeafNotOrdered",
                ),
                (
                    one(json!({"member": "calls", "op": "between", "low": "1", "high": "null"})),
                    "JsonLeafNotOrdered",
                ),
                (
                    one(json!({"member": "calls", "op": "between", "low": "[1]", "high": "2"})),
                    "JsonLeafNotOrdered",
                ),
                (
                    one(json!({"member": "", "op": "gt", "json": "1"})),
                    "JsonPath",
                ),
                (
                    json!({"path": "secret", "predicates": calls("gt")}),
                    "JsonPath",
                ),
                // The path has two steps, so a member of 125 is a full path
                // of 127, as deep as a document goes, and one of 126 deeper.
                (deep_member(125), "JsonPathNotOrdered"),
                (deep_member(126), "JsonTooDeep"),
            ] {
                assert_eq!(reason(&input), want, "{input}");
            }
            // A member that does not parse is refused at an offset into the
            // member's own text, whichever form it starts with.
            for (member, at) in [("a.b[", 4), ("[\"a\"].", 6), ("a..b", 2), ("[x]", 1)] {
                let error =
                    check(&one(json!({"member": member, "op": "gt", "json": "1"}))).unwrap_err();
                let dynamic::Error::Cipher(stack_encrypt::Error::Term(
                    stack_encrypt::index::TermError::JsonPath(error),
                )) = error
                else {
                    panic!("{member}: not a path error: {error:?}")
                };
                assert_eq!(error.at, at, "{member}: {error}");
            }
            for input in [
                input(1, calls("gte")),
                input(2, calls("gte")),
                input(
                    2,
                    json!([
                        {"member": "relationship", "op": "eq", "json": "\"a\""},
                        {"member": "calls", "op": "between", "low": "1", "high": "2"},
                    ]),
                ),
            ] {
                assert!(check(&input).is_ok(), "{input}");
            }
        }
    }

    mod given_the_fields_type {
        use super::*;

        /// A resolver whose `JsonSearch` names no element predicate domain:
        /// what a host presents that has not been taught the operand.
        struct Unnamed;

        impl TargetResolver for Unnamed {
            fn targets(&self) -> Vec<TargetDescriptor> {
                let mut targets = Documents.targets();
                targets[0].elements_query_sql_domain = None;
                targets
            }
            fn encrypt<'a, K: 'static>(
                &self,
                name: &str,
                options: Option<&TargetOptions>,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                parts: &stack_encrypt::context::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                Documents.encrypt(name, options, keyset, label, parts, plaintext)
            }
            fn decrypt<'a, K: 'static>(
                &self,
                name: &str,
                cipher: &'a StackCipher<K>,
                label: &Label,
                parts: &stack_encrypt::context::DeclaredContext,
                bytes: &[u8],
            ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
                Documents.decrypt(name, cipher, label, parts, bytes)
            }
            fn query<'a, K: 'static>(
                &self,
                name: &str,
                index: &IndexSpec,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                scopes: &stack_encrypt::context::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                Documents.query(name, index, keyset, label, scopes, plaintext)
            }
        }

        fn names(plan: &record::Plan, resolver: &impl TargetResolver) -> Vec<&'static str> {
            dynamic::field_operators(plan, "profile", resolver)
                .unwrap()
                .into_iter()
                .map(|(op, _)| op.name())
                .collect()
        }

        /// Answered, through the JSON index, on a field that orders a path
        /// and whose type names the operand's domain; its input is
        /// `path_predicates`.
        #[test]
        fn lists_it_when_a_path_is_ordered_and_the_domain_named() {
            let plan = contacts();
            assert!(
                names(&plan, &Documents).contains(&"element_match"),
                "listed"
            );
            let (_, index) = dynamic::field_operators(&plan, "profile", &Documents)
                .unwrap()
                .into_iter()
                .find(|(op, _)| *op == Op::ElementMatch)
                .unwrap();
            assert!(
                matches!(index, IndexSpec::Json(_)),
                "the JSON index answers it: {index:?}"
            );
            assert_eq!(
                Op::parse("element_match"),
                Some(Op::ElementMatch),
                "the wire name parses"
            );
            assert_eq!(
                Op::ElementMatch.input(),
                "path_predicates",
                "its input shape"
            );
            assert_eq!(
                Op::ElementMatch.fidelity(),
                Op::BetweenAt.fidelity(),
                "compared as the orderings compare"
            );
        }

        #[test]
        fn does_not_list_it_without_an_ordered_path() {
            let names = names(&plan_of(json!("JsonSearch")), &Documents);
            assert!(
                !names.contains(&"element_match"),
                "no ordering term to compare: {names:?}"
            );
        }

        #[test]
        fn does_not_answer_it_when_the_type_names_no_domain() {
            let wire = json!({
                "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                            "target": {"name": "JsonSearch", "options": {"ordered": ["$.a[*].b"]}}}
            });
            let plan = record::Plan::from_frame_with(
                dynamic::frame::serde::to_vec(&wire)
                    .unwrap()
                    .as_protected_ref(),
                &Unnamed,
            )
            .unwrap();
            let names = names(&plan, &Unnamed);
            assert!(names.contains(&"lt_at"), "the orderings still: {names:?}");
            assert!(!names.contains(&"element_match"), "{names:?}");
            let error = dynamic::check_query(
                &plan,
                "profile",
                Op::ElementMatch,
                json_frame(&json!({"path": "$.a[*]", "predicates": [
                    {"member": "b", "op": "gt", "json": "1"}
                ]})),
                &Unnamed,
            )
            .unwrap_err();
            assert_eq!(
                error.reason(),
                Some(Reason::OperatorNotAnswered),
                "{error:?}"
            );
        }
    }
}

/// `match`: a jsonpath predicate compiled to one operand, a tree of the
/// other operators' operands. `json_tree_match` is modelled over sealed
/// documents (`evaluate`), as the element predicate's tests model
/// `json_tree_element_match`, and held to an oracle of jsonpath's own
/// semantics over the plaintext; `packages/eql/tests/encryption` runs the
/// SQL against PostgreSQL's `jsonb_path_match`.
mod compiled_match {
    use super::*;

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestCaseError, TestRunner};
    use stack_encrypt::index::json::{JsonPath, JsonQuery};

    /// `profile`, ordering `$.age`, `$.name` and every contact's `calls`
    /// and `relationship`.
    fn people() -> record::Plan {
        plan_of(people_target())
    }

    fn people_target() -> Value {
        json!({
            "name": "JsonSearch",
            "options": {"ordered": [
                "$.age",
                "$.name",
                "$.contacts[*].calls",
                "$.contacts[*].relationship",
            ]}
        })
    }

    /// The bound every test reads its element leaves to.
    const BOUND: u32 = 4;

    fn input(predicate: &str, vars: Value) -> Value {
        json!({"predicate": predicate, "vars": vars.to_string(), "wildcard_bound": BOUND})
    }

    /// The operand's JSON, `eql_v4.query_json_predicate`.
    async fn operand<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &record::Plan,
        predicate: &str,
        vars: Value,
    ) -> Value {
        let term = term(keyset, plan, "match", input(predicate, vars)).await;
        assert_eq!(term.encoding(), "eql", "an EQL operand");
        assert_eq!(
            term.domain(),
            Some("eql_v4.query_json_predicate"),
            "bound as the target's compiled predicate domain"
        );
        match term.operand() {
            Operand::One(bytes) => serde_json::from_slice(bytes).unwrap(),
            other => panic!("one operand, got {other:?}"),
        }
    }

    /// The one operand `operator` derives for `input`, as JSON.
    async fn one<K: Source>(
        keyset: &KeysetCipher<'_, K>,
        plan: &record::Plan,
        operator: &str,
        input: Value,
    ) -> Value {
        match term(keyset, plan, operator, input).await.operand() {
            Operand::One(bytes) => serde_json::from_slice(bytes).unwrap(),
            Operand::Text(text) => json!(text),
            other => panic!("{operator}: {other:?}"),
        }
    }

    fn needle(value: &Value) -> JsonQuery {
        serde_json::from_value(value.clone()).unwrap()
    }

    /// What `json_tree_match(doc, operand)` answers, as the SQL evaluates
    /// each node: `and`, `or` and `not` in three-valued logic; `contains`
    /// as `@>` over the stored projection; `exists` as some entry at the
    /// selector; `cmp` as the first entry at the selector against each
    /// bound, compared as the SQL compares ordering terms (bytes), NULL with
    /// no entry or no term; `elements` as `json_tree_element_match`.
    fn evaluate(doc: &JsonDocument, node: &Value) -> Option<bool> {
        let (kind, argument) = node.as_object().unwrap().iter().next().unwrap();
        let children = || argument.as_array().unwrap().iter();
        match kind.as_str() {
            "and" => children()
                .try_fold(Some(true), |answer, child| {
                    match (answer, evaluate(doc, child)) {
                        (_, Some(false)) => Err(()),
                        (Some(true), Some(true)) => Ok(Some(true)),
                        _ => Ok(None),
                    }
                })
                .unwrap_or(Some(false)),
            "or" => children()
                .try_fold(Some(false), |answer, child| {
                    match (answer, evaluate(doc, child)) {
                        (_, Some(true)) => Err(()),
                        (Some(false), Some(false)) => Ok(Some(false)),
                        _ => Ok(None),
                    }
                })
                .unwrap_or(Some(true)),
            "not" => evaluate(doc, argument).map(|answer| !answer),
            "contains" => Some(needle(argument).matches(doc.selector_set())),
            "exists" => {
                let selector = tag(argument.as_str().unwrap());
                Some(doc.entries().iter().any(|e| e.selector() == &selector))
            }
            "cmp" => {
                let bounds = argument.as_object().unwrap();
                let selector = tag(bounds.values().next().unwrap()["s"].as_str().unwrap());
                let entry = doc.entries().iter().find(|e| e.selector() == &selector)?;
                let stored = entry.ordering_term()?;
                Some(bounds.iter().all(|(key, leaf)| {
                    let bound = Base64::decode_vec(leaf["op"].as_str().unwrap()).unwrap();
                    match key.as_str() {
                        "gt" => stored > bound.as_slice(),
                        "gte" => stored >= bound.as_slice(),
                        "lt" => stored < bound.as_slice(),
                        _ => stored <= bound.as_slice(),
                    }
                }))
            }
            "elements" => Some(
                super::element_match::element_match(doc, argument)
                    .expect("every array within the bound"),
            ),
            other => panic!("not a node: {other}"),
        }
    }

    /// A plan whose caller added a scope and a binding: a tenant and a row
    /// ID. The document is sealed under its column, then the tenant, then
    /// the row. So a query derives under the column and the tenant, and
    /// takes no binding. A read derives its selector or its key as a query
    /// does, and opens the entries it is given under the row too.
    mod given_a_scope_and_a_binding {
        use super::*;

        const TENANT: u64 = 7;
        const ROW: u64 = 9;

        /// The plan a document is sealed and read under.
        fn stored_under(tenant: u64, row: u64) -> record::Plan {
            scoped_plan_of(people_target(), tenant, Some(row))
        }

        /// The plan a query derives under.
        fn queried_under(tenant: u64) -> record::Plan {
            scoped_plan_of(people_target(), tenant, None)
        }

        fn ann() -> Value {
            json!({"name": "ann", "age": 36, "contacts": [
                {"relationship": "sibling", "calls": 7},
                {"relationship": "friend", "calls": 2}
            ]})
        }

        /// A predicate with a leaf of every kind: an existence test, an
        /// ordering, an equality and an element match.
        const PREDICATE: &str = "$.age >= $min && $.name == \"ann\" \
             && exists($.contacts[*] ? (@.relationship == $r && @.calls > 5))";

        fn vars() -> Value {
            json!({"min": 18, "r": "sibling"})
        }

        fn named_ann() -> Value {
            json!({"json": json!({"name": "ann"}).to_string()})
        }

        #[tokio::test]
        async fn a_query_under_the_scope_finds_the_document() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let doc = seal(&keyset, &stored_under(TENANT, ROW), &ann()).await;
            let plan = queried_under(TENANT);

            let contains = one(&keyset, &plan, "contains", named_ann()).await;
            assert!(needle(&contains).matches(doc.selector_set()), "contains");
            let predicate = operand(&keyset, &plan, PREDICATE, vars()).await;
            assert_eq!(evaluate(&doc, &predicate), Some(true), "{predicate}");

            // A binding is in no query: the same query finds the document
            // of another row.
            let other_row = seal(&keyset, &stored_under(TENANT, ROW + 1), &ann()).await;
            assert!(needle(&contains).matches(other_row.selector_set()));
            assert_eq!(evaluate(&other_row, &predicate), Some(true));
        }

        #[tokio::test]
        async fn a_query_under_another_scope_does_not_find_the_document() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let doc = seal(&keyset, &stored_under(TENANT, ROW), &ann()).await;

            for (other, whose) in [
                (queried_under(TENANT + 1), "another tenant"),
                (people(), "no tenant"),
            ] {
                let contains = one(&keyset, &other, "contains", named_ann()).await;
                assert!(!needle(&contains).matches(doc.selector_set()), "{whose}");
                let predicate = operand(&keyset, &other, PREDICATE, vars()).await;
                assert_eq!(evaluate(&doc, &predicate), Some(false), "{whose}");
            }
            // The query with no tenant does find a document sealed with
            // none.
            let plain = seal(&keyset, &people(), &ann()).await;
            let predicate = operand(&keyset, &people(), PREDICATE, vars()).await;
            assert_eq!(evaluate(&plain, &predicate), Some(true));
        }

        /// A query takes no binding, as before: a binding is in no query
        /// context.
        #[test]
        fn a_query_takes_no_binding() {
            let error = dynamic::check_query(
                &stored_under(TENANT, ROW),
                "profile",
                Op::Contains,
                json_frame(&named_ann()),
                &Documents,
            )
            .unwrap_err();
            assert_eq!(error.reason(), Some(Reason::BindInQuery));
        }

        #[tokio::test]
        async fn a_read_opens_under_the_scope_and_the_binding() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = stored_under(TENANT, ROW);
            let doc = seal(&keyset, &plan, &ann()).await;
            let name = || json!({"operation": "selector", "path": "$.name"});
            let selector_of = |plan: record::Plan| {
                let keyset = &keyset;
                async move {
                    let selector = one(keyset, &plan, "selector", json!({"path": "$.name"})).await;
                    selector.as_str().unwrap().to_owned()
                }
            };

            // `->` by selector: the entry is found under the tenant, and
            // it opens under the tenant and the row.
            let entry = extracted(&doc, &selector_of(queried_under(TENANT)).await);
            assert_eq!(entry.len(), 1, "the document has an entry at the selector");
            dynamic::check_json_open(
                &plan,
                "profile",
                json_frame(&name()),
                frame(vec![entry.clone()]),
                &Documents,
            )
            .expect("a read takes a plan with a binding");
            let names = open(&keyset, &plan, name(), vec![entry.clone()])
                .await
                .unwrap();
            assert_eq!(names, [vec![json!("ann")]]);

            // A wildcard read of every contact's calls.
            let calls = json!({"path": "$.contacts[*].calls"});
            let tokens = term(&keyset, &queried_under(TENANT), "subtree", calls).await;
            let Operand::TextList(tokens) = tokens.operand() else {
                panic!("a subtree read sends a list of tokens")
            };
            let opened = open(
                &keyset,
                &plan,
                json!({"operation": "subtree", "path": "$.contacts[*].calls"}),
                vec![subtree(&doc, tokens)],
            )
            .await
            .unwrap();
            assert_eq!(opened, [vec![json!(7), json!(2)]]);

            // The entry does not open under another row, or under no row.
            for (other, whose) in [
                (stored_under(TENANT, ROW + 1), "another row"),
                (queried_under(TENANT), "no row"),
            ] {
                let refused = open(&keyset, &other, name(), vec![entry.clone()]).await;
                assert!(refused.is_err(), "{whose}");
            }

            // Under another tenant, or none, the selector names no entry,
            // and the entry does not open.
            for (query, read, whose) in [
                (
                    queried_under(TENANT + 1),
                    stored_under(TENANT + 1, ROW),
                    "another tenant",
                ),
                (people(), people(), "no tenant"),
            ] {
                assert!(
                    extracted(&doc, &selector_of(query).await).is_empty(),
                    "{whose}"
                );
                let refused = open(&keyset, &read, name(), vec![entry.clone()]).await;
                assert!(refused.is_err(), "{whose}");
            }
        }
    }

    mod given_a_predicate {
        use super::*;

        /// Each leaf is the operand its operator derives for the same path
        /// and value: `exists` the selector, `contains` `eq_at`'s needle,
        /// `cmp` the ordering's leaf operand, `elements` `element_match`'s
        /// operand; and an ordering carries its guard, a node there, and
        /// under a `!` the `null` needle too.
        #[tokio::test]
        async fn each_leaf_is_its_operators_operand() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = people();
            let tree = operand(
                &keyset,
                &plan,
                "$.age >= $min && $.name == \"ann\" \
                 && exists($.contacts[*] ? (@.relationship == $r && @.calls > 5))",
                json!({"min": 18, "r": "sibling"}),
            )
            .await;
            let leaves = tree["and"].as_array().unwrap();
            assert_eq!(leaves.len(), 4, "{tree}");
            let selector = one(&keyset, &plan, "selector", json!({"path": "$.age"})).await;
            assert_eq!(leaves[0], json!({"exists": selector}), "the node is there");
            let gte = json!({"cmp": {"gte": one(&keyset, &plan, "gte_at", json!({"path": "$.age", "json": "18"})).await}});
            assert_eq!(leaves[1], gte, "the ordering's own leaf operand");
            let ann = one(
                &keyset,
                &plan,
                "eq_at",
                json!({"path": "$.name", "json": "\"ann\""}),
            )
            .await;
            assert!(
                needle(&leaves[2]["contains"]) == needle(&ann),
                "{}",
                leaves[2]
            );
            let elements = one(
                &keyset,
                &plan,
                "element_match",
                json!({"path": "$.contacts[*]", "wildcard_bound": BOUND, "predicates": [
                    {"member": "relationship", "op": "eq", "json": "\"sibling\""},
                    {"member": "calls", "op": "gt", "json": "5"},
                ]}),
            )
            .await;
            assert_eq!(
                leaves[3],
                json!({"elements": elements}),
                "element_match's operand"
            );

            // Under a `!`, the ordering is also not a `null`: eq_at's own
            // needle for `null` at the path.
            let negated = operand(&keyset, &plan, "!($.age >= $min)", json!({"min": 18})).await;
            let guarded = negated["not"]["and"].as_array().unwrap();
            assert_eq!(guarded.len(), 3, "{negated}");
            assert_eq!(guarded[0], json!({"exists": selector}), "the node is there");
            let null = one(
                &keyset,
                &plan,
                "eq_at",
                json!({"path": "$.age", "json": "null"}),
            )
            .await;
            assert!(
                needle(&guarded[1]["not"]["contains"]) == needle(&null),
                "and is not a null: {}",
                guarded[1]
            );
            assert_eq!(guarded[2], gte, "the ordering's own leaf operand");
        }

        /// `||`, `!` and the operators' guards keep their structure, and an
        /// ordering at a wildcard is an element predicate of one member.
        #[tokio::test]
        async fn the_boolean_structure_is_the_predicates() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = people();
            let tree = operand(
                &keyset,
                &plan,
                "!(exists($.name)) || $.contacts[*].calls < 2",
                json!({}),
            )
            .await;
            let either = tree["or"].as_array().unwrap();
            assert!(either[0]["not"]["exists"].is_string(), "{tree}");
            let m = either[1]["elements"]["m"].as_array().unwrap();
            assert_eq!(m.len(), 1, "one member: {tree}");
            assert!(m[0]["lt"].is_object(), "its bound: {tree}");
            assert_eq!(
                m[0]["t"].as_array().unwrap().len(),
                usize::try_from(BOUND).unwrap() + 1,
                "read to the input's bound, then the probe"
            );
        }
    }

    mod given_documents {
        use super::*;

        /// A document generated to the shape the predicates read: each
        /// field absent, `null` or a value of the one type its path holds.
        fn document() -> impl Strategy<Value = Value> {
            let names = prop::sample::select(vec!["ann", "bob", "cat"]);
            let field = |values: BoxedStrategy<Value>| {
                prop_oneof![
                    1 => Just(None),
                    1 => Just(Some(Value::Null)),
                    3 => values.prop_map(Some),
                ]
            };
            let contact = (
                proptest::option::of(names.clone()),
                proptest::option::of(0u64..6),
            )
                .prop_map(|(relationship, calls)| {
                    let mut contact = serde_json::Map::new();
                    if let Some(relationship) = relationship {
                        contact.insert("relationship".into(), json!(relationship));
                    }
                    if let Some(calls) = calls {
                        contact.insert("calls".into(), json!(calls));
                    }
                    Value::Object(contact)
                });
            (
                field((0u64..6).prop_map(|n| json!(n)).boxed()),
                field(names.clone().prop_map(|n| json!(n)).boxed()),
                field(any::<bool>().prop_map(|b| json!(b)).boxed()),
                proptest::option::of(prop::collection::vec(names, 0..3)),
                proptest::option::of(prop::collection::vec(contact, 0..=3)),
            )
                .prop_map(|(age, name, ok, tags, contacts)| {
                    let mut document = serde_json::Map::new();
                    for (key, value) in [("age", age), ("name", name), ("ok", ok)] {
                        if let Some(value) = value {
                            document.insert(key.into(), value);
                        }
                    }
                    if let Some(tags) = tags {
                        document.insert("tags".into(), json!(tags));
                    }
                    if let Some(contacts) = contacts {
                        document.insert("contacts".into(), json!(contacts));
                    }
                    Value::Object(document)
                })
        }

        /// A jsonpath predicate in the subset `match` reads, as text and as
        /// what jsonpath answers of it over a plaintext document.
        #[derive(Clone, Debug)]
        enum Plain {
            /// `path op value`.
            Compare(&'static str, &'static str, Value),
            /// `exists(path)`.
            Exists(&'static str),
            /// `exists(base ? (@member op value && …))`.
            Filter(&'static str, Vec<(&'static str, &'static str, Value)>),
            And(Box<Plain>, Box<Plain>),
            Or(Box<Plain>, Box<Plain>),
            Not(Box<Plain>),
        }

        impl Plain {
            fn text(&self) -> String {
                match self {
                    Plain::Compare(path, op, value) => format!("{path} {op} {value}"),
                    Plain::Exists(path) => format!("exists({path})"),
                    Plain::Filter(base, conditions) => {
                        let conditions: Vec<String> = conditions
                            .iter()
                            .map(|(member, op, value)| format!("@{member} {op} {value}"))
                            .collect();
                        format!("exists({base} ? ({}))", conditions.join(" && "))
                    }
                    Plain::And(a, b) => format!("({} && {})", a.text(), b.text()),
                    Plain::Or(a, b) => format!("({} || {})", a.text(), b.text()),
                    Plain::Not(a) => format!("!({})", a.text()),
                }
            }

            /// What jsonpath answers, in lax mode over a document with no
            /// array where a path names none: `None` for unknown.
            fn answer(&self, document: &Value) -> Option<bool> {
                match self {
                    Plain::Compare(path, op, value) => {
                        let items = JsonPath::parse(path).unwrap();
                        some_item(
                            items
                                .select(document)
                                .into_iter()
                                .map(|item| compare(item, op, value)),
                        )
                    }
                    Plain::Exists(path) => {
                        Some(!JsonPath::parse(path).unwrap().select(document).is_empty())
                    }
                    Plain::Filter(base, conditions) => Some(
                        JsonPath::parse(base)
                            .unwrap()
                            .select(document)
                            .into_iter()
                            .any(|element| {
                                conditions.iter().all(|(member, op, value)| {
                                    let item = match member.strip_prefix('.') {
                                        Some(key) => element.get(key),
                                        None => Some(element),
                                    };
                                    item.and_then(|item| compare(item, op, value)) == Some(true)
                                })
                            }),
                    ),
                    Plain::And(a, b) => match (a.answer(document), b.answer(document)) {
                        (Some(false), _) | (_, Some(false)) => Some(false),
                        (Some(true), Some(true)) => Some(true),
                        _ => None,
                    },
                    Plain::Or(a, b) => match (a.answer(document), b.answer(document)) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (Some(false), Some(false)) => Some(false),
                        _ => None,
                    },
                    Plain::Not(a) => a.answer(document).map(|answer| !answer),
                }
            }
        }

        /// jsonpath's `any`: true when one comparison is, else unknown
        /// when one is, else false (and false over no items).
        fn some_item(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
            let mut answer = Some(false);
            for one in answers {
                match one {
                    Some(true) => return Some(true),
                    None => answer = None,
                    Some(false) => {}
                }
            }
            answer
        }

        /// One jsonpath comparison: `null` equals only `null` and orders
        /// below nothing; two numbers, two strings or two booleans compare;
        /// anything else is unknown.
        fn compare(item: &Value, op: &str, value: &Value) -> Option<bool> {
            use std::cmp::Ordering;
            let order = match (item, value) {
                (Value::Null, Value::Null) => Some(Ordering::Equal),
                (Value::Null, _) | (_, Value::Null) => {
                    return Some(match op {
                        "==" => false,
                        "!=" => true,
                        _ => false,
                    })
                }
                (Value::Number(a), Value::Number(b)) => {
                    a.as_f64().unwrap().partial_cmp(&b.as_f64().unwrap())
                }
                (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
                (Value::Bool(a), Value::Bool(b)) if matches!(op, "==" | "!=") => Some(a.cmp(b)),
                _ => return None,
            }?;
            Some(match op {
                "==" => order.is_eq(),
                "!=" => order.is_ne(),
                "<" => order.is_lt(),
                "<=" => order.is_le(),
                ">" => order.is_gt(),
                _ => order.is_ge(),
            })
        }

        /// The predicates: each comparison `match` compiles, on paths of
        /// every shape the documents hold, and `&&`, `||` and `!` over them.
        fn predicate() -> impl Strategy<Value = Plain> {
            let ordering = prop::sample::select(vec!["<", "<=", ">", ">="]);
            let any_op = prop::sample::select(vec!["==", "!=", "<", "<=", ">", ">="]);
            let equality = prop::sample::select(vec!["==", "!="]);
            let name = prop::sample::select(vec!["ann", "bob", "cat"]).prop_map(|n| json!(n));
            let number = (0u64..6).prop_map(|n| json!(n));
            let leaf = prop_oneof![
                (any_op.clone(), number.clone()).prop_map(|(op, n)| Plain::Compare("$.age", op, n)),
                (any_op, name.clone()).prop_map(|(op, n)| Plain::Compare("$.name", op, n)),
                (equality.clone(), any::<bool>()).prop_map(|(op, b)| Plain::Compare(
                    "$.ok",
                    op,
                    json!(b)
                )),
                (
                    equality,
                    prop::sample::select(vec!["$.age", "$.name", "$.ok"])
                )
                    .prop_map(|(op, path)| Plain::Compare(path, op, Value::Null)),
                prop::sample::select(vec!["$.age", "$.name", "$.tags", "$.tags[*]", "$.contacts"])
                    .prop_map(Plain::Exists),
                name.clone()
                    .prop_map(|n| Plain::Compare("$.tags[*]", "==", n)),
                (
                    prop::sample::select(vec!["==", "<", "<=", ">", ">="]),
                    number.clone()
                )
                    .prop_map(|(op, n)| Plain::Compare(
                        "$.contacts[*].calls",
                        op,
                        n
                    )),
                name.clone()
                    .prop_map(|n| Plain::Filter("$.tags[*]", vec![("", "==", n)])),
                name.clone()
                    .prop_map(|n| Plain::Filter("$.contacts[*]", vec![(".relationship", "==", n)])),
                (name, ordering, number).prop_map(|(n, op, m)| Plain::Filter(
                    "$.contacts[*]",
                    vec![(".relationship", "==", n), (".calls", op, m)]
                )),
            ];
            leaf.prop_recursive(3, 12, 2, |inner| {
                prop_oneof![
                    (inner.clone(), inner.clone())
                        .prop_map(|(a, b)| Plain::And(Box::new(a), Box::new(b))),
                    (inner.clone(), inner.clone())
                        .prop_map(|(a, b)| Plain::Or(Box::new(a), Box::new(b))),
                    inner.prop_map(|a| Plain::Not(Box::new(a))),
                ]
            })
        }

        /// Over random documents and predicates, the compiled operand is
        /// true of exactly the documents jsonpath is true of over the
        /// plaintext, so a WHERE returns jsonpath's rows. Its answer is
        /// jsonpath's (true, false or unknown: `None`, SQL NULL), save
        /// that it may be unknown where jsonpath says false: an ordering
        /// over a JSON `null` under an even number of `!` sends no `null`
        /// needle, and is NULL there, which picks the same rows.
        #[test]
        fn picks_jsonpaths_rows_over_the_plaintext() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let cipher = runtime.block_on(common::stack_cipher());
            let keyset = cipher.default_keyset();
            let plan = people();
            let mut runner = TestRunner::new(Config {
                cases: 256,
                ..Config::default()
            });
            runner
                .run(&(document(), predicate()), |(document, predicate)| {
                    let text = predicate.text();
                    let (doc, tree) = runtime.block_on(async {
                        (
                            seal(&keyset, &plan, &document).await,
                            operand(&keyset, &plan, &text, json!({})).await,
                        )
                    });
                    let (got, want) = (evaluate(&doc, &tree), predicate.answer(&document));
                    let same_rows = (got == Some(true)) == (want == Some(true));
                    let same_answer = got == want || (want == Some(false) && got.is_none());
                    if !(same_rows && same_answer) {
                        return Err(TestCaseError::fail(format!(
                            "{text} over {document}: got {got:?}, want {want:?}"
                        )));
                    }
                    Ok(())
                })
                .unwrap();
        }

        /// The three-valued cases a hand-written WHERE has: an ordering is
        /// unknown of a node with no ordering term (a boolean), and so is
        /// `!` of it, where an absent path is false; an ordering of a
        /// `null` is false under an odd number of `!`, where the `null`
        /// needle is sent, and unknown elsewhere, which matches no row as
        /// false does; `!=` is true of a `null`; and `== null` finds only a
        /// `null`.
        #[tokio::test]
        async fn unknown_null_and_absent_answer_as_jsonpath_does() {
            let cipher = common::stack_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = people();
            for (document, predicate, want) in [
                (json!({"age": true}), "$.age < 3", None),
                (json!({"age": true}), "!($.age < 3)", None),
                (
                    json!({"age": true}),
                    "!($.age < 3) || exists($.age)",
                    Some(true),
                ),
                (
                    json!({"age": true}),
                    "!($.age < 3) && $.age == 1",
                    Some(false),
                ),
                (json!({"age": null}), "$.age < 3", None),
                (json!({"age": null}), "!(!($.age < 3))", None),
                (json!({"age": null}), "$.age < 3 || $.age == 1", None),
                (json!({"age": null}), "!($.age < 3)", Some(true)),
                (
                    json!({"age": null}),
                    "!($.age < 3 || $.age == 1)",
                    Some(true),
                ),
                (
                    json!({"age": null}),
                    "!($.age < 3) && exists($.age)",
                    Some(true),
                ),
                (
                    json!({"age": null}),
                    "!(!($.age < 3) && exists($.age))",
                    None,
                ),
                (json!({}), "$.age < 3", Some(false)),
                (json!({}), "!($.age < 3)", Some(true)),
                (json!({"age": null}), "$.age != 3", Some(true)),
                (json!({}), "$.age != 3", Some(false)),
                (json!({"age": null}), "$.age != null", Some(false)),
                (json!({"age": 1}), "$.age != null", Some(true)),
                (json!({"age": null}), "$.age == null", Some(true)),
                (json!({}), "$.age == null", Some(false)),
                (json!({"age": 1}), "$.age == null", Some(false)),
            ] {
                let doc = seal(&keyset, &plan, &document).await;
                let tree = operand(&keyset, &plan, predicate, json!({})).await;
                assert_eq!(evaluate(&doc, &tree), want, "{predicate} over {document}");
            }
        }
    }

    mod given_an_input_it_cannot_answer {
        use super::*;

        fn check(input: &Value) -> Result<(), dynamic::Error> {
            dynamic::check_query(
                &people(),
                "profile",
                Op::Match,
                json_frame(input),
                &Documents,
            )
        }

        /// Shared native/Go predicate refusals preserve structured diagnostics.
        #[test]
        fn shared_predicate_refusals() {
            let cases: Value = serde_json::from_str(include_str!(
                "../../../conformance/stack-encrypt/v1/eql-json-v1.cases.json"
            ))
            .unwrap();
            assert_eq!(cases["version"], 1);
            assert_eq!(cases["profile"], "eql-json-v1");
            for case in cases["predicate_refusals"].as_array().unwrap() {
                let predicate = case["predicate"].as_str().unwrap();
                assert_eq!(
                    predicate.find(case["at_text"].as_str().unwrap()),
                    Some(case["at"].as_u64().unwrap() as usize)
                );
                let request = match case.get("vars") {
                    Some(vars) => input(predicate, vars.clone()),
                    None => json!({"predicate": predicate}),
                };
                let error = check(&request).unwrap_err();
                let payload = stack_encrypt::ErrorPayload::payload(&error);
                assert_eq!(
                    error.reason().map(Reason::as_str),
                    case["reason"].as_str(),
                    "{}",
                    case["id"]
                );
                assert_eq!(payload["at"], case["at"], "{}", case["id"]);
                assert_eq!(payload["construct"], case["construct"], "{}", case["id"]);
                assert_eq!(error.field(), Some("profile"));
                let rendered = format!("{error} {payload:?}");
                assert!(
                    !rendered.contains("secret") && !rendered.contains(predicate),
                    "{}: the error holds the caller's text: {rendered}",
                    case["id"]
                );
            }
        }

        /// A refusal names its reason, the construct and its offset in the
        /// caller's text, and the field; the input's own shape is refused
        /// as the other operators refuse theirs.
        #[test]
        fn is_refused_with_its_reason_and_offset() {
            for (predicate, vars, reason, at) in [
                ("$.age + 1 > 2", json!({}), "json_predicate_unsupported", 6),
                ("$.age >", json!({}), "json_predicate_syntax", 7),
                (
                    "$.age > $n",
                    json!({}),
                    "json_predicate_unknown_variable",
                    8,
                ),
                (
                    "$.age > $n",
                    json!({"n": [1]}),
                    "json_predicate_value_type",
                    8,
                ),
                (
                    "$.tags[*] != \"a\"",
                    json!({}),
                    "json_predicate_not_equal_at_wildcard",
                    10,
                ),
                ("$.tags[0] == \"a\"", json!({}), "json_path_position", 6),
            ] {
                let error = check(&input(predicate, vars)).unwrap_err();
                assert_eq!(
                    error.reason().map(Reason::as_str),
                    Some(reason),
                    "{predicate}"
                );
                assert_eq!(error.field(), Some("profile"), "{predicate}");
                let payload = stack_encrypt::ErrorPayload::payload(&error);
                assert_eq!(payload["at"], json!(at), "{predicate}: {payload:?}");
                assert!(payload["construct"].is_string(), "{predicate}: {payload:?}");
            }
            for (input, reason) in [
                (
                    json!({"predicate": "$.a == 1", "vars": "[]"}),
                    "json_vars_not_object",
                ),
                (json!({"predicate": "$.a == 1", "vars": "{"}), "json_syntax"),
                (
                    json!({"predicate": "$.a == 1", "wildcard_bound": 0}),
                    "json_wildcard_bound_zero",
                ),
                (json!({"predicate": "$.a == 1", "other": 1}), "json_input"),
                (json!({"vars": "{}"}), "json_input"),
            ] {
                let error = check(&input).unwrap_err();
                assert_eq!(error.reason().map(Reason::as_str), Some(reason), "{input}");
            }
            let error = check(&input("$.height > 1", json!({}))).unwrap_err();
            assert!(
                matches!(
                    error,
                    dynamic::Error::Cipher(stack_encrypt::Error::Term(
                        stack_encrypt::index::TermError::JsonPathNotOrdered
                    ))
                ),
                "an ordering at a path the field does not order: {error:?}"
            );
            assert!(
                check(&json!({"predicate": "$.a == 1"})).is_ok(),
                "vars may be absent"
            );
        }

        /// The engine refuses vars that are not a JSON object. The error
        /// names the field and the kind of value that the vars are, and
        /// never contains the value. The message says that the vars are of
        /// that kind, and not a JSON object.
        #[test]
        fn refuses_vars_that_are_not_an_object_saying_what_they_are() {
            for (vars, found, phrase) in [
                (r#"["secret"]"#, "array", "an array"),
                ("null", "null", "null"),
                (r#""secret""#, "string", "a string"),
                ("7", "uint64", "a uint64"),
                ("-7", "int64", "an int64"),
                ("1.5", "float64", "a float64"),
                ("true", "bool", "a bool"),
            ] {
                let request = json!({"predicate": "$.a == $v", "vars": vars});
                let error = check(&request).unwrap_err();
                assert_eq!(
                    error.reason().map(Reason::as_str),
                    Some("json_vars_not_object"),
                    "{vars}: the reason"
                );
                assert_eq!(error.field(), Some("profile"), "{vars}: the field");
                assert_eq!(
                    error.found().map(|found| found.as_str()),
                    Some(found),
                    "{vars}: what was found"
                );
                let payload = stack_encrypt::ErrorPayload::payload(&error);
                assert_eq!(
                    Value::Object(payload.clone()),
                    json!({
                        "field": "profile",
                        "location": ["profile"],
                        "reason": "json_vars_not_object",
                        "found": found
                    }),
                    "{vars}: the payload"
                );
                let message = error.to_string();
                assert_eq!(
                    message,
                    format!(
                        r#"the vars of the match are {phrase}, not a JSON object (field "profile")"#
                    ),
                    "{vars}: the message"
                );
                assert!(!message.contains("secret"), "{vars}: no value: {message}");
            }
        }

        /// The engine refuses vars that are not an object before it reads
        /// the predicate. The input here has a predicate that is not UTF-8,
        /// and the vars `[]`. The error is about the vars.
        #[test]
        fn refuses_vars_before_reading_the_predicate() {
            /// The input of a match whose predicate is bytes. A binding can
            /// send the predicate as bytes.
            struct Input<'a> {
                predicate: &'a [u8],
                vars: &'a str,
            }
            struct Bytes<'a>(&'a [u8]);
            impl serde::Serialize for Bytes<'_> {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    s.serialize_bytes(self.0)
                }
            }
            impl serde::Serialize for Input<'_> {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    use serde::ser::SerializeMap;
                    let mut map = s.serialize_map(Some(2))?;
                    map.serialize_entry("predicate", &Bytes(self.predicate))?;
                    map.serialize_entry("vars", self.vars)?;
                    map.end()
                }
            }
            let request = |vars| {
                OwnedFrame::from_buffer(
                    dynamic::frame::serde::to_vec(&Input {
                        predicate: &[0xff, 0xfe],
                        vars,
                    })
                    .unwrap(),
                )
                .unwrap()
            };
            let check = |vars| {
                dynamic::check_query(&people(), "profile", Op::Match, request(vars), &Documents)
                    .unwrap_err()
            };
            let error = check("[]");
            assert_eq!(
                error.reason().map(Reason::as_str),
                Some("json_vars_not_object"),
                "the vars are refused first"
            );
            assert_eq!(
                error.found().map(|found| found.as_str()),
                Some("array"),
                "what the vars are"
            );
            assert_eq!(
                check("{}").reason().map(Reason::as_str),
                Some("json_input"),
                "with object vars, the predicate that is not UTF-8 is refused"
            );
        }
    }

    mod given_the_fields_type {
        use super::*;

        /// A resolver whose `JsonSearch` names no compiled predicate
        /// domain: what a host presents that has not been taught the
        /// operand.
        struct Unnamed;

        impl TargetResolver for Unnamed {
            fn targets(&self) -> Vec<TargetDescriptor> {
                let mut targets = Documents.targets();
                targets[0].predicate_query_sql_domain = None;
                targets
            }
            fn encrypt<'a, K: 'static>(
                &self,
                name: &str,
                options: Option<&TargetOptions>,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                parts: &stack_encrypt::context::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                Documents.encrypt(name, options, keyset, label, parts, plaintext)
            }
            fn decrypt<'a, K: 'static>(
                &self,
                name: &str,
                cipher: &'a StackCipher<K>,
                label: &Label,
                parts: &stack_encrypt::context::DeclaredContext,
                bytes: &[u8],
            ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
                Documents.decrypt(name, cipher, label, parts, bytes)
            }
            fn query<'a, K: 'static>(
                &self,
                name: &str,
                index: &IndexSpec,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                scopes: &stack_encrypt::context::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                Documents.query(name, index, keyset, label, scopes, plaintext)
            }
        }

        fn names(plan: &record::Plan, resolver: &impl TargetResolver) -> Vec<&'static str> {
            dynamic::field_operators(plan, "profile", resolver)
                .unwrap()
                .into_iter()
                .map(|(op, _)| op.name())
                .collect()
        }

        /// Answered through the JSON index whenever the type names the
        /// domain, an ordered path or none, as the last operator; its input
        /// is `predicate` and it is exact.
        #[test]
        fn lists_it_when_the_domain_is_named() {
            for plan in [people(), plan_of(json!("JsonSearch"))] {
                assert_eq!(names(&plan, &Documents).last(), Some(&"match"));
            }
            assert_eq!(Op::parse("match"), Some(Op::Match), "the wire name parses");
            assert_eq!(Op::Match.input(), "predicate", "its input shape");
            assert_eq!(Op::Match.fidelity(), dynamic::Fidelity::Exact);
            let (_, index) = dynamic::field_operators(&people(), "profile", &Documents)
                .unwrap()
                .into_iter()
                .find(|(op, _)| *op == Op::Match)
                .unwrap();
            assert!(matches!(index, IndexSpec::Json(_)), "{index:?}");
        }

        #[test]
        fn does_not_answer_it_when_the_type_names_no_domain() {
            let wire = json!({
                "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                            "target": "JsonSearch"}
            });
            let plan = record::Plan::from_frame_with(
                dynamic::frame::serde::to_vec(&wire)
                    .unwrap()
                    .as_protected_ref(),
                &Unnamed,
            )
            .unwrap();
            let names = names(&plan, &Unnamed);
            assert!(names.contains(&"eq_at"), "the others still: {names:?}");
            assert!(!names.contains(&"match"), "{names:?}");
            let error = dynamic::check_query(
                &plan,
                "profile",
                Op::Match,
                json_frame(&input("$.a == 1", json!({}))),
                &Unnamed,
            )
            .unwrap_err();
            assert_eq!(
                error.reason(),
                Some(Reason::OperatorNotAnswered),
                "{error:?}"
            );
        }

        /// A type's own list, which a host reads from its descriptors, has
        /// `match` only when the type names the domain: a host that has not
        /// been taught the operand sees no new operator.
        #[test]
        fn a_types_operators_name_it_only_with_the_domain() {
            assert!(
                Documents.targets()[0].operators().contains(&Op::Match),
                "named"
            );
            let unnamed = Unnamed.targets()[0].operators();
            assert!(!unnamed.contains(&Op::Match), "{unnamed:?}");
            assert!(unnamed.contains(&Op::EqAt), "{unnamed:?}");
        }
    }
}
