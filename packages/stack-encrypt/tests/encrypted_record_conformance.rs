//! The runner for the shared encrypted-record conformance profile.
//!
//! Each case encrypts rows under a plan as typed records
//! (`EncryptedRecord`), writes them as a frame, and checks the frame's form.
//! It then reads the frame back, after a mutation where the case has one.
//! It decrypts the record, or checks the refusal at the stage the case
//! names. See
//! `conformance/stack-encrypt/encrypted-records-contract.md`.
#![cfg(feature = "dynamic")]
mod common;

use std::collections::BTreeSet;

use common::conformance::Input;
use common::frames::frame;
use miette::Diagnostic as _;
use serde::Deserialize;
use serde_json::{Map, Value};
use stack_encrypt::dynamic::frame::{Frame, OwnedFrame, ARRAY, OBJECT, PASSTHROUGH};
use stack_encrypt::dynamic::record::{self, EncryptedRecord};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{AsProtectedRef as _, ErrorPayload as _, SealedValue, StackCipher};

const PROFILE: &str = "record-encrypted-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    version: u32,
    profile: String,
    required_capabilities: Vec<String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    plan: Value,
    batch: bool,
    rows: Vec<Value>,
    #[serde(default)]
    frame: Option<Value>,
    #[serde(default)]
    mutation: Option<Mutation>,
    #[serde(default)]
    opened: Option<Vec<Value>>,
    #[serde(default)]
    expected_error: Option<ExpectedError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    path: Vec<Value>,
    op: String,
    #[serde(default)]
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedError {
    stage: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    fields: Option<Map<String, Value>>,
}

/// Check a refusal against the case's `code` and payload `fields`.
fn refused(id: &str, error: &stack_encrypt::dynamic::Error, expected: &ExpectedError) {
    assert_eq!(
        error.code().map(|code| code.to_string()).as_deref(),
        expected.code.as_deref(),
        "{id}: {error}"
    );
    assert_eq!(
        Some(&error.payload()),
        expected.fields.as_ref(),
        "{id}: {error}"
    );
}

/// A frame, split into its containers. A scalar, or a passthrough node,
/// keeps its frame bytes as they are.
#[derive(Clone, Debug, PartialEq)]
enum Node {
    Leaf(Vec<u8>),
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
}

impl Node {
    fn of(frame: Frame<'_>) -> Self {
        if let Some(entries) = frame.entries() {
            return Node::Object(
                entries
                    .map(|(key, item)| (key.to_owned(), Node::of(item)))
                    .collect(),
            );
        }
        if let Some(items) = frame.elements() {
            return Node::Array(items.map(Node::of).collect());
        }
        Node::Leaf(frame.as_bytes().to_vec())
    }

    fn write(&self, out: &mut Vec<u8>) {
        let count = |len: usize| u32::try_from(len).expect("short").to_le_bytes();
        match self {
            Node::Leaf(bytes) => out.extend_from_slice(bytes),
            Node::Object(entries) => {
                out.push(OBJECT);
                out.extend_from_slice(&count(entries.len()));
                for (key, item) in entries {
                    out.extend_from_slice(&count(key.len()));
                    out.extend_from_slice(key.as_bytes());
                    item.write(out);
                }
            }
            Node::Array(items) => {
                out.push(ARRAY);
                out.extend_from_slice(&count(items.len()));
                for item in items {
                    item.write(out);
                }
            }
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The same value, with every object's keys sorted: objects compare by
    /// key, as the contract says.
    fn sorted(&self) -> Self {
        match self {
            Node::Leaf(bytes) => Node::Leaf(bytes.clone()),
            Node::Array(items) => Node::Array(items.iter().map(Node::sorted).collect()),
            Node::Object(entries) => {
                let mut entries: Vec<_> = entries
                    .iter()
                    .map(|(key, item)| (key.clone(), item.sorted()))
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                Node::Object(entries)
            }
        }
    }
}

fn leaf<T: stack_encrypt::Encrypt>(value: T) -> Node {
    Node::Leaf(frame(value).frame().as_bytes().to_vec())
}

fn null() -> Node {
    Node::Leaf(OwnedFrame::null().frame().as_bytes().to_vec())
}

/// A value as the profile spells it: `{type, text}`, an array of values,
/// `{"$object": {...}}`, or null.
fn plain(value: &Value) -> Node {
    match value {
        Value::Null => null(),
        Value::Array(items) => Node::Array(items.iter().map(plain).collect()),
        Value::Object(map) if map.contains_key("$object") => {
            assert_eq!(map.len(), 1, "an $object has one key");
            let Value::Object(entries) = &map["$object"] else {
                panic!("an $object is an object")
            };
            Node::Object(
                entries
                    .iter()
                    .map(|(key, item)| (key.clone(), plain(item)))
                    .collect(),
            )
        }
        Value::Object(_) => {
            let input: Input = serde_json::from_value(value.clone()).expect("a typed value");
            Node::Leaf(
                common::conformance::value(&input)
                    .frame()
                    .as_bytes()
                    .to_vec(),
            )
        }
        other => panic!("not a value: {other}"),
    }
}

/// A row: an object of its fields' values.
fn row(value: &Value) -> Node {
    let Value::Object(fields) = value else {
        panic!("a row is an object of fields")
    };
    Node::Object(
        fields
            .iter()
            .map(|(name, value)| (name.clone(), plain(value)))
            .collect(),
    )
}

/// A node as a mutation spells it. `$sealed` is the bytes of `sealed`.
fn shaped(shape: &Value, sealed: &[u8]) -> Node {
    match shape {
        Value::Null => null(),
        Value::String(text) if text == "$sealed" => leaf(sealed),
        Value::String(text) => {
            assert!(!text.starts_with('$'), "{text} is not a mutation's node");
            leaf(text.clone())
        }
        Value::Array(items) => Node::Array(items.iter().map(|item| shaped(item, sealed)).collect()),
        Value::Object(map) => {
            if let Some(input) = map.get("$value") {
                return plain(input);
            }
            if let Some(hex) = map.get("$hex") {
                return leaf(common::unhex(hex.as_str().expect("hex text")));
            }
            if let Some(inner) = map.get("$passthrough") {
                let mut bytes = vec![PASSTHROUGH];
                bytes.extend(shaped(inner, sealed).bytes());
                return Node::Leaf(bytes);
            }
            Node::Object(
                map.iter()
                    .map(|(key, item)| (key.clone(), shaped(item, sealed)))
                    .collect(),
            )
        }
        other => panic!("not a node: {other}"),
    }
}

/// The bytes a bytes leaf holds.
fn bytes_of(node: &Node) -> Option<Vec<u8>> {
    let Node::Leaf(frame) = node else { return None };
    recipher_frame::serde::from_slice::<&[u8]>(frame)
        .ok()
        .map(<[u8]>::to_vec)
}

/// Check `node` against the frame form `shape`. Objects compare by key.
fn check(id: &str, shape: &Value, node: &Node, at: &str) {
    match shape {
        Value::String(text) if text == "$sealed" => {
            let bytes = bytes_of(node).unwrap_or_else(|| panic!("{id}: {at} is not bytes"));
            SealedValue::from_bytes(&bytes)
                .unwrap_or_else(|_| panic!("{id}: {at} is not a sealed value's bytes"));
        }
        Value::String(text) if text == "$bytes" => {
            assert!(bytes_of(node).is_some(), "{id}: {at} is not bytes");
        }
        Value::String(text) => {
            assert!(!text.starts_with('$'), "{id}: {text} is not a frame node");
            assert_eq!(
                node,
                &leaf(text.clone()),
                "{id}: {at} is not the text {text:?}"
            );
        }
        Value::Null => assert_eq!(node, &null(), "{id}: {at} is not null"),
        Value::Array(items) => {
            let Node::Array(nodes) = node else {
                panic!("{id}: {at} is not an array")
            };
            assert_eq!(items.len(), nodes.len(), "{id}: {at} has another length");
            for (i, (item, node)) in items.iter().zip(nodes).enumerate() {
                check(id, item, node, &format!("{at}[{i}]"));
            }
        }
        Value::Object(map) if map.contains_key("$value") => {
            assert_eq!(map.len(), 1, "{id}: a $value has one key");
            assert_eq!(node, &plain(&map["$value"]), "{id}: {at} is another value");
        }
        Value::Object(map) => {
            let Node::Object(entries) = node else {
                panic!("{id}: {at} is not an object")
            };
            let keys: BTreeSet<&str> = entries.iter().map(|(key, _)| key.as_str()).collect();
            let expected: BTreeSet<&str> = map.keys().map(String::as_str).collect();
            assert_eq!(keys, expected, "{id}: {at} has other keys");
            assert_eq!(keys.len(), entries.len(), "{id}: {at} repeats a key");
            for (key, item) in entries {
                check(id, &map[key], item, &format!("{at}.{key}"));
            }
        }
        other => panic!("{id}: not a frame node: {other}"),
    }
}

/// The first sealed value's bytes in a frame, for a mutation's `$sealed`.
fn first_sealed(node: &Node) -> Option<Vec<u8>> {
    match node {
        Node::Leaf(_) => bytes_of(node).filter(|bytes| SealedValue::from_bytes(bytes).is_ok()),
        Node::Array(items) => items.iter().find_map(first_sealed),
        Node::Object(entries) => entries.iter().find_map(|(_, item)| first_sealed(item)),
    }
}

/// Apply `mutation` to the frame.
fn mutate(root: &mut Node, mutation: &Mutation, sealed: &[u8]) {
    let Some((last, path)) = mutation.path.split_last() else {
        assert_eq!(mutation.op, "set", "the root can only be set");
        *root = shaped(&mutation.value, sealed);
        return;
    };
    let mut at = root;
    for step in path {
        at = match (at, step) {
            (Node::Array(items), Value::Number(n)) => {
                &mut items[usize::try_from(n.as_u64().expect("an index")).expect("index")]
            }
            (Node::Object(entries), Value::String(key)) => {
                &mut entries
                    .iter_mut()
                    .find(|(name, _)| name == key)
                    .unwrap_or_else(|| panic!("no {key}"))
                    .1
            }
            _ => panic!("a path step that does not fit the frame"),
        };
    }
    match (at, last, mutation.op.as_str()) {
        (Node::Array(items), Value::Number(n), "set") => {
            let at = usize::try_from(n.as_u64().expect("an index")).expect("index");
            items[at] = shaped(&mutation.value, sealed);
        }
        (Node::Object(entries), Value::String(key), op) => {
            let found = entries.iter().position(|(name, _)| name == key);
            match (op, found) {
                ("remove", Some(at)) => {
                    let _ = entries.remove(at);
                }
                ("duplicate", Some(at)) => {
                    let entry = entries[at].clone();
                    entries.push(entry);
                }
                ("set", found) => {
                    let node = shaped(&mutation.value, sealed);
                    match found {
                        Some(at) => entries[at].1 = node,
                        None => entries.push((key.clone(), node)),
                    }
                }
                _ => panic!("an operation that does not fit the frame"),
            }
        }
        _ => panic!("a mutation that does not fit the frame"),
    }
}

fn owned(bytes: &[u8]) -> OwnedFrame {
    common::frames::owned(bytes)
}

#[tokio::test]
async fn encrypted_record_conformance() {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../conformance/stack-encrypt/v1/record-encrypted-v1.cases.json"
    ))
    .expect("the corpus parses");
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.profile, PROFILE);
    assert_eq!(
        corpus.required_capabilities,
        ["records", "encrypted-records", "refusals"]
    );
    let mut ids = BTreeSet::new();
    let cipher = StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("a cipher");
    let keyset = cipher.default_keyset();

    for case in &corpus.cases {
        let id = case.id.as_str();
        assert!(!id.is_empty() && ids.insert(id), "{id}: a unique id");
        assert!(
            case.batch || case.rows.len() == 1,
            "{id}: one row unless a batch"
        );
        assert_eq!(
            case.expected_error.is_some(),
            case.opened.is_none(),
            "{id}: a case either opens or is refused"
        );
        let stage = case
            .expected_error
            .as_ref()
            .map(|expected| expected.stage.as_str());
        assert!(
            matches!(stage, None | Some("encrypt" | "frame" | "read" | "decrypt")),
            "{id}: a known stage"
        );
        let declaration = recipher_frame::serde::to_vec(&case.plan).expect("a plan frame");
        let plan = record::plan(declaration.as_protected_ref()).expect("the plan parses");

        let rows: Vec<Node> = case.rows.iter().map(row).collect();
        let source = if case.batch {
            Node::Array(rows)
        } else {
            rows.into_iter().next().expect("one row")
        };
        let source = owned(&source.bytes());

        // Encrypt, as one record or a batch.
        let written = if case.batch {
            match record::encrypt::<Vec<EncryptedRecord>, _>(&keyset, &source, &plan) {
                Ok(pending) => {
                    let records = pending.await.expect("encrypt");
                    EncryptedRecord::batch_to_frame(&records).expect("written")
                }
                Err(error) => {
                    assert_eq!(stage, Some("encrypt"), "{id}: {error}");
                    refused(id, &error, case.expected_error.as_ref().expect("a refusal"));
                    continue;
                }
            }
        } else {
            match record::encrypt::<EncryptedRecord, _>(&keyset, &source, &plan) {
                Ok(pending) => pending.await.expect("encrypt").to_frame().expect("written"),
                Err(error) => {
                    assert_eq!(stage, Some("encrypt"), "{id}: {error}");
                    refused(id, &error, case.expected_error.as_ref().expect("a refusal"));
                    continue;
                }
            }
        };
        assert_ne!(stage, Some("encrypt"), "{id}: encrypt accepted the rows");

        let mut node = Node::of(written.frame());
        if let Some(shape) = &case.frame {
            check(id, shape, &node, "frame");
        }
        assert_eq!(
            node.bytes(),
            written.frame().as_bytes(),
            "{id}: the frame splits and joins as it was"
        );

        if let Some(mutation) = &case.mutation {
            let sealed = first_sealed(&node).unwrap_or_default();
            mutate(&mut node, mutation, &sealed);
        }
        let bytes = node.bytes();
        let Ok(sent) = Frame::parse(&bytes) else {
            assert_eq!(stage, Some("frame"), "{id}: the frame does not parse");
            continue;
        };
        assert_ne!(stage, Some("frame"), "{id}: the frame parsed");

        // Read back, and decrypt.
        let decrypted = if case.batch {
            match EncryptedRecord::batch_from_frame(sent) {
                Ok(records) => {
                    if case.mutation.is_none() {
                        let again = EncryptedRecord::batch_to_frame(&records).expect("written");
                        assert_eq!(again.frame().as_bytes(), bytes, "{id}: written again");
                    }
                    record::decrypt(&cipher, records, &plan, None)
                }
                Err(error) => {
                    assert_eq!(stage, Some("read"), "{id}: {error}");
                    refused(id, &error, case.expected_error.as_ref().expect("a refusal"));
                    continue;
                }
            }
        } else {
            match EncryptedRecord::from_frame(sent) {
                Ok(record) => {
                    if case.mutation.is_none() {
                        let again = record.to_frame().expect("written");
                        assert_eq!(again.frame().as_bytes(), bytes, "{id}: written again");
                    }
                    record::decrypt(&cipher, record, &plan, None)
                }
                Err(error) => {
                    assert_eq!(stage, Some("read"), "{id}: {error}");
                    refused(id, &error, case.expected_error.as_ref().expect("a refusal"));
                    continue;
                }
            }
        };
        assert_ne!(stage, Some("read"), "{id}: the frame was read");
        let pending = match decrypted {
            Ok(pending) => pending,
            Err(error) => {
                assert_eq!(stage, Some("decrypt"), "{id}: {error}");
                refused(id, &error, case.expected_error.as_ref().expect("a refusal"));
                continue;
            }
        };
        assert_eq!(stage, None, "{id}: decrypt accepted the record");
        let opened = pending
            .await
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        let expected: Vec<Node> = case
            .opened
            .as_ref()
            .expect("opened rows")
            .iter()
            .map(row)
            .collect();
        let expected = if case.batch {
            Node::Array(expected)
        } else {
            expected.into_iter().next().expect("one row")
        };
        assert_eq!(
            Node::of(opened.frame()).sorted(),
            expected.sorted(),
            "{id}: the rows decrypt as expected"
        );
    }
}
