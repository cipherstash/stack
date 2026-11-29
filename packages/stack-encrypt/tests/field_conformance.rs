//! One field of a record encrypted and decrypted alone, shared with every
//! runner: the `record-fields-v1` profile.
//!
//! A field's node, encrypted alone under the plan, is the node it has in a
//! whole row. It has the same outputs, terms, and key descriptors. The node
//! opens inside a whole row. A whole row's node opens alone.
//!
//! The vectors pin each node's terms and descriptors, and one ciphertext
//! that every runner must open. The Go runner is pending: the Go SDK has no
//! call for one field yet.
#![cfg(all(feature = "dynamic", feature = "testing"))]
mod common;

use common::conformance::{value, Input};
use common::frames::object;
use common::{hex, unhex};
use serde::{Deserialize, Serialize};
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record, OneFieldPlan, Planned};
use stack_encrypt::kms::{DataKeySource, IndexKeySource};
use stack_encrypt::target::{
    Bind, CallerContext, DecryptSource, EncryptTarget, OptionalContext, Scope,
};
use stack_encrypt::{
    AsProtectedRef as _, CipherText, DecryptFrom, EncryptInto, Error, KeysetCipher, SealedValue,
    StackCipherText,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

const PROFILE: &str = "record-fields-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    version: u32,
    profile: String,
    seed: String,
    required_capabilities: Vec<String>,
    plans: BTreeMap<String, serde_json::Value>,
    rows: BTreeMap<String, BTreeMap<String, Input>>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    plan: String,
    field: String,
    #[serde(default)]
    input: Option<Input>,
    /// The value of the field once the input is read as its type, where it
    /// differs from the input.
    #[serde(default)]
    stored: Option<Input>,
    /// The scope and the binding that the call passes, if any.
    #[serde(default)]
    call: Option<Call>,
    #[serde(default)]
    expected_error: Option<ExpectedError>,
}

/// The context argument of a call: a scope, a binding after it, or both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    #[serde(default)]
    scope: Option<Input>,
    #[serde(default)]
    bind: Option<Input>,
}

impl Call {
    /// The call's context, as a binding passes it to `_with_context`.
    fn context(&self) -> CallerContext {
        let piece = |input: &Input| {
            dynamic::context(value(input).into_buffer().as_protected_ref())
                .expect("a context part")
                .into_inner()
        };
        match (&self.scope, &self.bind) {
            (Some(scope), Some(bind)) => Scope::new(piece(scope)).bind(piece(bind)).into(),
            (Some(scope), None) => Scope::new(piece(scope)).into(),
            (None, Some(bind)) => Bind::new(piece(bind)).into(),
            (None, None) => panic!("a call names a scope, a binding or both"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedError {
    /// `plan` for `Plan::one_field`. `encrypt` or `decrypt` for the call.
    stage: String,
    reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Vector {
    /// The input's frame.
    frame: String,
    /// The descriptor of every data key the field alone requests, in order.
    descriptors: Vec<String>,
    /// The field's node, its outputs by key. The ciphertext leaf's bytes
    /// are under `c`. Each term's bytes are under its index key. The node is
    /// `None` for a null stored as SQL `NULL`. Such a null has no node.
    node: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    version: u32,
    profile: String,
    producer: String,
    cases: BTreeMap<String, Vector>,
}

fn plan_of(declaration: &serde_json::Value) -> record::Plan {
    let declaration = recipher_frame::serde::to_vec(declaration).unwrap();
    record::plan(declaration.as_protected_ref()).unwrap()
}

/// The row of `plan` with `field` set to `value`.
fn row_with(base: &BTreeMap<String, Input>, field: &str, input: &Input) -> OwnedFrame {
    object(
        base.iter()
            .map(|(name, other)| {
                let value = if name == field {
                    value(input)
                } else {
                    value(other)
                };
                (name.as_str(), value)
            })
            .collect(),
    )
}

/// The bytes a passthrough node holds: a stored term.
fn passthrough_bytes(payload: &stack_encrypt::PassthroughFrame) -> Vec<u8> {
    use vitaminc_aead::Decrypt;
    let frame = payload.parse().expect("one frame");
    vitaminc_aead::Encrypt::visit(frame, Vec::<u8>::sink()).expect("bytes")
}

/// A node as the vectors write it.
fn outputs(node: &StackCipherText) -> BTreeMap<String, String> {
    let CipherText::Map(outputs) = node else {
        panic!("a node is a map of outputs")
    };
    outputs
        .iter()
        .map(|(key, output)| {
            let bytes = match output {
                CipherText::Single(leaf) => leaf.to_bytes(),
                CipherText::Passthrough(term) => passthrough_bytes(term),
                other => panic!("{key}: an output of another shape: {other:?}"),
            };
            (key.clone(), hex(&bytes))
        })
        .collect()
}

/// The terms of a node: every output but the ciphertext. Each ciphertext
/// is sealed under a nonce of its own.
fn terms(node: &BTreeMap<String, String>) -> BTreeMap<&String, &String> {
    node.iter().filter(|(key, _)| *key != "c").collect()
}

/// A node from the vectors' form.
fn node_from(outputs: &BTreeMap<String, String>) -> StackCipherText {
    CipherText::Map(
        outputs
            .iter()
            .map(|(key, bytes)| {
                let output = if key == "c" {
                    CipherText::Single(SealedValue::from_bytes(&unhex(bytes)).unwrap())
                } else {
                    CipherText::Passthrough(common::passthrough(unhex(bytes)))
                };
                (key.clone(), output)
            })
            .collect(),
    )
}

/// The node of `name` in a stored record, if the record has one.
fn take_node(
    stored: StackCipherText,
    name: &str,
) -> (Vec<(String, StackCipherText)>, Option<StackCipherText>) {
    let CipherText::Map(fields) = stored else {
        panic!("a record is a map of fields")
    };
    let (mine, others): (Vec<_>, Vec<_>) = fields.into_iter().partition(|(key, _)| key == name);
    (others, mine.into_iter().next().map(|(_, node)| node))
}

/// A copy of a stored tree: a stored tree is not `Clone`.
fn copy(tree: &StackCipherText) -> StackCipherText {
    let leaf = |leaf: &SealedValue| SealedValue::from_bytes(&leaf.to_bytes()).unwrap();
    match tree {
        CipherText::Single(sealed) => CipherText::Single(leaf(sealed)),
        CipherText::EmptySequence(sealed) => CipherText::EmptySequence(leaf(sealed)),
        CipherText::EmptyMap(sealed) => CipherText::EmptyMap(leaf(sealed)),
        CipherText::Sequence(items) => CipherText::Sequence(items.iter().map(copy).collect()),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .iter()
                .map(|(key, node)| (key.clone(), copy(node)))
                .collect(),
        ),
        CipherText::Passthrough(payload) => {
            CipherText::Passthrough(stack_encrypt::PassthroughFrame(payload.0.clone()))
        }
    }
}

/// A decrypted value or record, read as JSON to compare.
fn json(frame: &OwnedFrame) -> serde_json::Value {
    recipher_frame::serde::from_slice(frame.frame().as_bytes()).unwrap()
}

async fn encrypt_alone<K: DataKeySource + IndexKeySource + Sync + 'static>(
    keyset: &KeysetCipher<'_, K>,
    one: &OneFieldPlan,
    input: &Input,
    call: Option<&CallerContext>,
) -> Result<Option<StackCipherText>, Error> {
    seal(keyset, Planned::new(one, value(input)), call).await
}

/// Encrypt `source` under the call's context, or with none.
async fn seal<T, S, K>(
    keyset: &KeysetCipher<'_, K>,
    source: S,
    call: Option<&CallerContext>,
) -> Result<T, Error>
where
    S: EncryptInto,
    T: EncryptTarget<S, ContextInput = OptionalContext<CallerContext>> + 'static,
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    match call {
        Some(context) => {
            source
                .encrypt_into_with_context(keyset, context.clone())
                .await
        }
        None => source.encrypt_into(keyset).await,
    }
}

/// Decrypt `source` under the call's context, or with none.
async fn open<S, K>(
    keyset: &KeysetCipher<'_, K>,
    source: S,
    call: Option<&CallerContext>,
) -> Result<OwnedFrame, Error>
where
    S: DecryptSource<OwnedFrame, ContextInput = OptionalContext<CallerContext>>,
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    match call {
        Some(context) => {
            OwnedFrame::decrypt_from_with_context(source, keyset, context.clone()).await
        }
        None => OwnedFrame::decrypt_from(source, keyset).await,
    }
}

fn reason(error: &Error) -> &'static str {
    match error {
        Error::Input(refusal) => refusal.reason().expect("a reason").as_str(),
        other => panic!("an input refusal, not {other:?}"),
    }
}

#[tokio::test]
async fn field_conformance() {
    let update = common::fixture_updates_requested_or_panic();
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../conformance/stack-encrypt/v1/record-fields-v1.cases.json"
    ))
    .unwrap();
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.profile, PROFILE);
    assert_eq!(
        corpus.required_capabilities,
        ["one-field", "row-equivalence", "frozen-open"]
    );
    let seed: [u8; 32] = unhex(&corpus.seed).try_into().expect("a 32-byte seed");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/stack-encrypt/v1/record-fields-v1.expected.rust-native.json");
    let baseline: BTreeMap<String, Vector> = if update {
        BTreeMap::new()
    } else {
        let expected: Expected = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(expected.version, 1);
        assert_eq!(expected.profile, PROFILE);
        assert_eq!(expected.producer, "rust-native");
        expected.cases
    };
    let plans: BTreeMap<&String, record::Plan> = corpus
        .plans
        .iter()
        .map(|(name, declaration)| (name, plan_of(declaration)))
        .collect();
    let cipher = common::deterministic_cipher(seed).await;
    let keyset = cipher.default_keyset();
    let mut vectors = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let mut refused = 0;
    for case in &corpus.cases {
        assert!(
            !case.id.is_empty() && ids.insert(case.id.clone()),
            "{}",
            case.id
        );
        eprintln!("field conformance: {}", case.id);
        let plan = &plans[&case.plan];

        if let Some(expected) = &case.expected_error {
            refused += 1;
            assert!(
                !baseline.contains_key(&case.id),
                "{}: a refusal has no vector",
                case.id
            );
            refuse(plan, case, expected).await;
            continue;
        }

        let input = case.input.as_ref().expect("a positive case has an input");
        let stored = case.stored.as_ref().unwrap_or(input);
        let one = plan.one_field(&case.field).unwrap();
        let call = case.call.as_ref().map(Call::context);
        let call = call.as_ref();
        let base = &corpus.rows[&case.plan];
        assert!(
            base.contains_key(&case.field),
            "{}: the row has the field",
            case.id
        );

        // The field alone, and the row with the field set to the input.
        let alone = encrypt_alone(&keyset, &one, input, call).await.unwrap();
        let row: StackCipherText = seal(
            &keyset,
            Planned::new(plan, row_with(base, &case.field, input)),
            call,
        )
        .await
        .unwrap();
        let (others, in_row) = take_node(row, &case.field);
        assert_eq!(
            alone.is_some(),
            in_row.is_some(),
            "{}: a node in both or neither",
            case.id
        );
        let node = alone.as_ref().map(outputs);
        if let (Some(alone), Some(in_row)) = (&node, &in_row) {
            let in_row = outputs(in_row);
            assert_eq!(
                alone.keys().collect::<Vec<_>>(),
                in_row.keys().collect::<Vec<_>>(),
                "{}: the same outputs",
                case.id
            );
            assert_eq!(terms(alone), terms(&in_row), "{}: the same terms", case.id);
        }

        // The descriptors: alone, each is one the row requests too.
        let (recording, sent) = common::recording_cipher().await;
        let _: Option<StackCipherText> = seal(
            &recording.default_keyset(),
            Planned::new(&one, value(input)),
            call,
        )
        .await
        .unwrap();
        let descriptors = sent.lock().unwrap().generated();
        sent.lock().unwrap().generate.clear();
        let _: StackCipherText = seal(
            &recording.default_keyset(),
            Planned::new(plan, row_with(base, &case.field, input)),
            call,
        )
        .await
        .unwrap();
        let in_row_descriptors = sent.lock().unwrap().generated();
        for descriptor in &descriptors {
            assert!(
                in_row_descriptors.contains(descriptor),
                "{}: {descriptor}",
                case.id
            );
        }

        let vector = Vector {
            frame: hex(value(input).frame().as_bytes()),
            descriptors,
            node,
        };
        let expected = if update { &vector } else { &baseline[&case.id] };
        assert_eq!(vector.frame, expected.frame, "{}: the frame", case.id);
        assert_eq!(
            vector.descriptors, expected.descriptors,
            "{}: the descriptors",
            case.id
        );
        assert_eq!(
            vector
                .node
                .as_ref()
                .map(|node| node.keys().collect::<Vec<_>>()),
            expected
                .node
                .as_ref()
                .map(|node| node.keys().collect::<Vec<_>>()),
            "{}: the frozen outputs",
            case.id
        );
        assert_eq!(
            vector.node.as_ref().map(terms),
            expected.node.as_ref().map(terms),
            "{}: the frozen terms",
            case.id
        );

        // The fresh node and the frozen one open alone and inside the row,
        // and the row's own node opens alone. The plan says whether the
        // field opens: a field with no `c` and no EQL type opens to nothing.
        let field = one.field();
        let opens = field.has_ciphertext() || field.target().is_some();
        let frozen = expected.node.as_ref().map(node_from);
        vectors.insert(case.id.clone(), vector);
        if !opens {
            continue;
        }
        let want = json(&value(stored));
        let nodes = [alone, in_row, frozen];
        for (at, node) in nodes.into_iter().enumerate() {
            let fresh = node.as_ref().map(copy);
            if call.is_some() {
                if let Some(node) = &node {
                    assert!(
                        OwnedFrame::decrypt_from(Planned::new(&one, copy(node)), &keyset)
                            .await
                            .is_err(),
                        "{}: node {at} opens only under the call's context",
                        case.id
                    );
                }
            }
            let opened = open(&keyset, Planned::new(&one, node), call).await.unwrap();
            assert_eq!(json(&opened), want, "{}: node {at} opens alone", case.id);
            let mut fields: Vec<(String, StackCipherText)> = others
                .iter()
                .map(|(key, node)| (key.clone(), copy(node)))
                .collect();
            if let Some(fresh) = fresh {
                fields.push((case.field.clone(), fresh));
            }
            let opened = open(&keyset, Planned::new(plan, CipherText::Map(fields)), call)
                .await
                .unwrap();
            assert_eq!(
                json(&opened)[&case.field],
                want,
                "{}: node {at} opens in the row",
                case.id
            );
        }
    }
    assert!(refused > 0 && !vectors.is_empty());
    if update {
        let expected = Expected {
            version: 1,
            profile: PROFILE.into(),
            producer: "rust-native".into(),
            cases: vectors,
        };
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&expected).unwrap() + "\n",
        )
        .unwrap();
    } else {
        assert_eq!(
            vectors.keys().collect::<Vec<_>>(),
            baseline.keys().collect::<Vec<_>>(),
            "the vectors are exactly the positive cases"
        );
    }
}

/// A refused case: refused at its stage, naming its field, before any key
/// is requested.
async fn refuse(plan: &record::Plan, case: &Case, expected: &ExpectedError) {
    assert!(
        case.call.is_none(),
        "{}: a refusal passes no context",
        case.id
    );
    let (cipher, generates, retrieves) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let refusal: dynamic::Error = match expected.stage.as_str() {
        "plan" => {
            assert!(
                case.input.is_none(),
                "{}: a plan refusal has no input",
                case.id
            );
            plan.one_field(&case.field).unwrap_err()
        }
        "encrypt" => {
            let one = plan.one_field(&case.field).unwrap();
            let input = case.input.as_ref().expect("an input to encrypt");
            let error = encrypt_alone(&keyset, &one, input, None).await.unwrap_err();
            let Error::Input(refusal) = error else {
                panic!("{}: an input refusal, not {error:?}", case.id)
            };
            *refusal
        }
        "decrypt" => {
            let one = plan.one_field(&case.field).unwrap();
            let node = match &case.input {
                Some(input) => encrypt_alone(&keyset, &one, input, None).await.unwrap(),
                None => None,
            };
            let retrieved = retrieves.load(Ordering::SeqCst);
            let error = OwnedFrame::decrypt_from(Planned::new(&one, node), &keyset)
                .await
                .unwrap_err();
            assert_eq!(
                retrieves.load(Ordering::SeqCst),
                retrieved,
                "{}: no key retrieved",
                case.id
            );
            let reason = reason(&error);
            let Error::Input(refusal) = error else {
                unreachable!("{reason}")
            };
            *refusal
        }
        other => panic!("{}: unknown stage {other}", case.id),
    };
    assert_eq!(
        refusal.reason().map(|r| r.as_str()),
        Some(expected.reason.as_str()),
        "{}",
        case.id
    );
    assert_eq!(
        refusal.field(),
        Some(case.field.as_str()),
        "{}: names the field",
        case.id
    );
    if expected.stage != "decrypt" {
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "{}: no key generated",
            case.id
        );
    }
    if let Some(input) = &case.input {
        let message = format!("{refusal} {refusal:?}");
        if !input.text.is_empty() {
            assert!(!message.contains(&input.text), "{}: {message}", case.id);
        }
    }
}
