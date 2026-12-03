//! One field of a plan that is data, encrypted and decrypted alone
//! (`Plan::one_field`): the field's node is the one it has in a whole row.
//!
//! A row encrypted under the plan and a value encrypted alone under the
//! field are checked against each other in both directions:
//!
//! - A node encrypted alone decrypts inside a whole row.
//! - A whole row's node decrypts alone.
//! - The two nodes' index terms are the same bytes.
//! - Their keys are requested under the same descriptors.
//!
//! The tests cover every output kind, nulls in both modes, and a batch.
//! They also cover the plan's scopes and bindings, a field that names an
//! EQL type, and each refusal.
#![cfg(all(feature = "dynamic", feature = "testing"))]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use common::frames::{frame, object};
use proptest::prelude::*;
use stack_encrypt::dynamic::frame::{Frame, OwnedFrame};
use stack_encrypt::dynamic::{
    self, record, OneFieldPlan, Planned, Reason, TargetDescriptor, TargetError, TargetResolver,
    ValueKind,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::target::{
    AeadContext, AllowsNoContext, DeclaredContext, Decryption, EncryptTarget, IndexSpec,
    OptionalContext, Scope,
};
use stack_encrypt::{
    AsProtectedRef, CipherText, DecryptFrom, EncryptInto, Error, KeysetCipher, Label, NonEmpty,
    Pending, SealedValue, StackCipher, StackCipherText,
};

async fn cipher() -> StackCipher<FakeDataKeySource> {
    common::stack_cipher().await
}

fn plan_of(declaration: serde_json::Value) -> record::Plan {
    let declaration = recipher_frame::serde::to_vec(&declaration).unwrap();
    record::plan(declaration.as_protected_ref()).unwrap()
}

/// A plan with every kind of output. It has a ciphertext alone, a
/// ciphertext with each index, and an index alone. It also has a null
/// sealed, a null as SQL `NULL`, and a passthrough.
fn plan() -> record::Plan {
    plan_of(serde_json::json!({
        "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" },
        "bio": { "context": ["users", "bio"], "outputs": ["c", "match"], "type": "string" },
        "age": { "context": ["users", "age"], "outputs": ["c", "ore"], "type": "uint32" },
        "score": { "context": ["users", "score"], "outputs": ["c", "ope"], "type": "int64" },
        "notes": { "context": ["users", "notes"], "outputs": ["c"] },
        "lookup": { "context": ["users", "lookup"], "outputs": ["eq"], "type": "string" },
        "visits": {
            "context": ["users", "visits"], "outputs": ["c", "eq"], "type": "uint64", "null": "sealed"
        },
        "nickname": {
            "context": ["users", "nickname"], "outputs": ["c", "eq"], "type": "string", "null": "sql"
        },
        "id": { "context": ["users", "id"], "outputs": ["passthrough"], "type": "uint64" },
    }))
}

/// The fields of [`plan`] that are encrypted. Each can be asked for alone.
const ENCRYPTED: [&str; 8] = [
    "email", "bio", "age", "score", "notes", "lookup", "visits", "nickname",
];

/// The fields of [`plan`] that come back from a decrypt: all but the
/// index-only `lookup`.
const OPENED: [&str; 8] = [
    "email", "bio", "age", "score", "notes", "visits", "nickname", "id",
];

/// One value of each field of [`plan`]. `visits` and `nickname` are null
/// when `nulls` is set: sealed, and absent.
fn values(nulls: bool) -> Vec<(&'static str, OwnedFrame)> {
    let null = || frame(None::<u64>);
    vec![
        ("email", frame("ada@example.com")),
        ("bio", frame("wrote the first program")),
        ("age", frame(36u32)),
        ("score", frame(-7i64)),
        ("notes", frame(vec!["engines", "looms"])),
        ("lookup", frame("ada")),
        ("visits", if nulls { null() } else { frame(12u64) }),
        ("nickname", if nulls { null() } else { frame("countess") }),
        ("id", frame(9u64)),
    ]
}

fn value(nulls: bool, name: &str) -> OwnedFrame {
    values(nulls)
        .into_iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .unwrap()
}

fn row(nulls: bool) -> OwnedFrame {
    object(values(nulls))
}

/// A decrypted value or record, read as JSON to compare.
fn json(frame: &OwnedFrame) -> serde_json::Value {
    recipher_frame::serde::from_slice(frame.frame().as_bytes()).unwrap()
}

/// A copy of a stored tree: a stored tree is not `Clone`, since a binding
/// never needs two of one.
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

fn fields(stored: StackCipherText) -> Vec<(String, StackCipherText)> {
    let CipherText::Map(fields) = stored else {
        panic!("a record is a map of fields")
    };
    fields
}

/// The node of `name` in a stored record, if the record has one.
fn node_of(stored: &StackCipherText, name: &str) -> Option<StackCipherText> {
    fields(copy(stored))
        .into_iter()
        .find(|(key, _)| key == name)
        .map(|(_, node)| node)
}

/// `stored` with `node` as the node of `name`, in place of the one it had.
fn with_node(stored: &StackCipherText, name: &str, node: StackCipherText) -> StackCipherText {
    CipherText::Map(
        fields(copy(stored))
            .into_iter()
            .map(|(key, old)| {
                let node = if key == name { copy(&node) } else { old };
                (key, node)
            })
            .collect(),
    )
}

/// A node's outputs by key. A term is its bytes. A ciphertext is only a
/// marker, because each one is sealed under a nonce of its own.
fn outputs(node: &StackCipherText) -> BTreeMap<String, Option<Vec<u8>>> {
    let CipherText::Map(outputs) = node else {
        panic!("a node is a map of outputs")
    };
    outputs
        .iter()
        .map(|(key, output)| {
            let bytes = match output {
                CipherText::Passthrough(term) => Some(term.0.clone()),
                _ => None,
            };
            (key.clone(), bytes)
        })
        .collect()
}

/// The refusal inside a crate error: what a binding reads its reason and
/// field from.
fn refusal(error: &Error) -> &dynamic::Error {
    match error {
        Error::Input(refusal) => refusal,
        other => panic!("an input refusal, not {other:?}"),
    }
}

async fn encrypt_alone(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    one: &OneFieldPlan,
    value: OwnedFrame,
) -> Option<StackCipherText> {
    Planned::new(one, value).encrypt_into(keyset).await.unwrap()
}

mod equivalence {
    use super::*;

    /// A node encrypted alone replaces the row's own node in a whole row.
    /// The row then decrypts, for every field and both null modes. The
    /// node's terms are the bytes of the row's node.
    #[tokio::test]
    async fn a_field_encrypted_alone_decrypts_inside_a_whole_row() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        for nulls in [false, true] {
            let stored: StackCipherText = Planned::new(&plan, row(nulls))
                .encrypt_into(&keyset)
                .await
                .unwrap();
            for name in ENCRYPTED {
                let one = plan.one_field(name).unwrap();
                let alone = encrypt_alone(&keyset, &one, value(nulls, name)).await;
                let in_row = node_of(&stored, name);
                assert_eq!(
                    alone.is_some(),
                    in_row.is_some(),
                    "{name}: a node alone exactly when the row has one"
                );
                let Some(alone) = alone else { continue };
                assert_eq!(
                    outputs(&alone),
                    outputs(in_row.as_ref().unwrap()),
                    "{name}: the same outputs and terms"
                );
                let mixed = with_node(&stored, name, alone);
                let opened = OwnedFrame::decrypt_from(Planned::new(&plan, mixed), &keyset)
                    .await
                    .unwrap();
                let whole = OwnedFrame::decrypt_from(Planned::new(&plan, copy(&stored)), &keyset)
                    .await
                    .unwrap();
                assert_eq!(json(&opened), json(&whole), "{name}: the row opens");
            }
        }
    }

    /// A whole row's node decrypts alone to the field's value. A row with
    /// no node for a `"null": "sql"` field opens the field alone as a null.
    #[tokio::test]
    async fn a_whole_rows_field_decrypts_alone() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        for nulls in [false, true] {
            let stored: StackCipherText = Planned::new(&plan, row(nulls))
                .encrypt_into(&keyset)
                .await
                .unwrap();
            let whole = json(
                &OwnedFrame::decrypt_from(Planned::new(&plan, copy(&stored)), &keyset)
                    .await
                    .unwrap(),
            );
            for name in OPENED.into_iter().filter(|name| *name != "id") {
                let one = plan.one_field(name).unwrap();
                let opened =
                    OwnedFrame::decrypt_from(Planned::new(&one, node_of(&stored, name)), &keyset)
                        .await
                        .unwrap();
                assert_eq!(json(&opened), whole[name], "{name}");
                assert_eq!(
                    json(&opened),
                    json(&value(nulls, name)),
                    "{name}: the value encrypted"
                );
            }
        }
    }

    /// The key of a field encrypted alone is requested under the descriptor
    /// it is requested under in a whole row: the same context.
    #[tokio::test]
    async fn the_key_is_requested_under_the_rows_descriptor() {
        let (cipher, sent) = common::recording_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let _: StackCipherText = Planned::new(&plan, row(false))
            .encrypt_into(&keyset)
            .await
            .unwrap();
        let in_row = sent.lock().unwrap().generated();
        for name in ENCRYPTED.into_iter().filter(|name| *name != "lookup") {
            sent.lock().unwrap().generate.clear();
            let one = plan.one_field(name).unwrap();
            let _: Option<StackCipherText> = Planned::new(&one, value(false, name))
                .encrypt_into(&keyset)
                .await
                .unwrap();
            let alone = sent.lock().unwrap().generated();
            assert!(!alone.is_empty(), "{name}: a key");
            for descriptor in alone {
                assert!(
                    in_row.contains(&descriptor),
                    "{name}: {descriptor} is a descriptor of the row"
                );
            }
        }
    }

    /// The borrowed form reads a frame the caller keeps, and gives the same
    /// node as the owned form.
    #[tokio::test]
    async fn a_borrowed_frame_encrypts_as_an_owned_one() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("email").unwrap();
        let value = frame("ada@example.com");
        let borrowed: Option<StackCipherText> = Planned::new(&one, value.frame())
            .encrypt_into(&keyset)
            .await
            .unwrap();
        let owned = encrypt_alone(&keyset, &one, frame("ada@example.com")).await;
        assert_eq!(
            outputs(borrowed.as_ref().unwrap()),
            outputs(&owned.unwrap())
        );
        let opened = OwnedFrame::decrypt_from(Planned::new(&one, borrowed.unwrap()), &keyset)
            .await
            .unwrap();
        assert_eq!(opened.frame(), value.frame());
    }

    /// A value of another width is read as the field's type, as it is in a
    /// whole row.
    #[tokio::test]
    async fn a_value_is_converted_to_the_fields_type() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("age").unwrap();
        let node = encrypt_alone(&keyset, &one, frame(36u64)).await.unwrap();
        let typed = encrypt_alone(&keyset, &one, frame(36u32)).await.unwrap();
        assert_eq!(outputs(&node), outputs(&typed), "the same term");
        let opened = OwnedFrame::decrypt_from(Planned::new(&one, node), &keyset)
            .await
            .unwrap();
        assert_eq!(opened.frame(), frame(36u32).frame(), "opens as uint32");
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

        /// For any text and any age, a node alone and a row's node open
        /// each other. A row refuses some values, such as text with a code
        /// point that the equality index cannot normalise. The field alone
        /// refuses them with the same error.
        #[test]
        fn any_value_opens_alone_and_in_a_row(email in ".{0,40}", age in any::<u32>()) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let cipher = cipher().await;
                let keyset = cipher.default_keyset();
                let plan = plan_of(serde_json::json!({
                    "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" },
                    "age": { "context": ["users", "age"], "outputs": ["c", "ore"], "type": "uint32" },
                }));
                let source = object(vec![("email", frame(email.as_str())), ("age", frame(age))]);
                let stored = Planned::new(&plan, source)
                    .encrypt_into::<StackCipherText, _>(&keyset)
                    .await;
                let email_alone = Planned::new(&plan.one_field("email").unwrap(), frame(email.as_str()))
                    .encrypt_into::<Option<StackCipherText>, _>(&keyset)
                    .await;
                let stored = match (stored, email_alone) {
                    (Ok(stored), Ok(_)) => stored,
                    (Err(row), Err(alone)) => {
                        prop_assert_eq!(row.to_string(), alone.to_string());
                        return Ok(());
                    }
                    (row, alone) => {
                        prop_assert!(false, "the row and the field disagree: {:?} {:?}", row.err(), alone.err());
                        unreachable!()
                    }
                };
                for (name, value) in [("email", frame(email.as_str())), ("age", frame(age))] {
                    let one = plan.one_field(name).unwrap();
                    let alone = encrypt_alone(&keyset, &one, value).await.unwrap();
                    let in_row = node_of(&stored, name).unwrap();
                    prop_assert_eq!(outputs(&alone), outputs(&in_row));
                    let opened = OwnedFrame::decrypt_from(Planned::new(&one, in_row), &keyset)
                        .await
                        .unwrap();
                    prop_assert_eq!(json(&opened), json(&value_of(name, &email, age)));
                    let mixed = with_node(&stored, name, alone);
                    let back = OwnedFrame::decrypt_from(Planned::new(&plan, mixed), &keyset)
                        .await
                        .unwrap();
                    prop_assert_eq!(&json(&back)["email"], &serde_json::json!(email));
                    prop_assert_eq!(&json(&back)["age"], &serde_json::json!(age));
                }
                Ok(())
            })?;
        }
    }

    fn value_of(name: &str, email: &str, age: u32) -> OwnedFrame {
        if name == "email" {
            frame(email)
        } else {
            frame(age)
        }
    }
}

mod nulls {
    use super::*;

    /// A sealed null has a node, as long as a value's, and opens as a null.
    #[tokio::test]
    async fn a_sealed_null_has_a_node() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("visits").unwrap();
        let null = encrypt_alone(&keyset, &one, frame(None::<u64>))
            .await
            .expect("a sealed null is stored");
        let some = encrypt_alone(&keyset, &one, frame(12u64)).await.unwrap();
        let (CipherText::Map(null_outputs), CipherText::Map(some_outputs)) = (&null, &some) else {
            panic!("nodes")
        };
        let leaf = |outputs: &[(String, StackCipherText)]| match &outputs[0].1 {
            CipherText::Single(leaf) => leaf.to_bytes().len(),
            other => panic!("a ciphertext, not {other:?}"),
        };
        assert_eq!(leaf(null_outputs), leaf(some_outputs), "padded");
        let opened = OwnedFrame::decrypt_from(Planned::new(&one, null), &keyset)
            .await
            .unwrap();
        assert!(opened.frame().is_null());
    }

    /// A null of a `"null": "sql"` field has no node and requests no key,
    /// and no node opens as a null with no key either.
    #[tokio::test]
    async fn an_sql_null_has_no_node() {
        let (cipher, generates, retrieves) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("nickname").unwrap();
        let none: Option<StackCipherText> = Planned::new(&one, frame(None::<String>))
            .encrypt_into(&keyset)
            .await
            .unwrap();
        assert!(none.is_none());
        let opened = OwnedFrame::decrypt_from(Planned::new(&one, none), &keyset)
            .await
            .unwrap();
        assert!(opened.frame().is_null());
        assert_eq!(generates.load(Ordering::SeqCst), 0);
        assert_eq!(retrieves.load(Ordering::SeqCst), 0);
    }

    /// No node is a missing field for a field that does not store a null
    /// as SQL `NULL`, refused before any key is requested.
    #[tokio::test]
    async fn no_node_is_refused_for_any_other_field() {
        let (cipher, _, retrieves) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        for name in ["email", "visits"] {
            let one = plan.one_field(name).unwrap();
            let error =
                OwnedFrame::decrypt_from(Planned::new(&one, None::<StackCipherText>), &keyset)
                    .await
                    .unwrap_err();
            assert_eq!(
                refusal(&error).reason(),
                Some(Reason::FieldMissing),
                "{name}"
            );
            assert_eq!(refusal(&error).field(), Some(name));
        }
        assert_eq!(retrieves.load(Ordering::SeqCst), 0);
    }

    /// A null on a field that says nothing of nulls is refused, naming the
    /// field, before any key is requested.
    #[tokio::test]
    async fn a_null_is_refused_where_the_field_takes_none() {
        let (cipher, generates, _) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("age").unwrap();
        let error = Planned::new(&one, frame(None::<u32>))
            .encrypt_into::<Option<StackCipherText>, _>(&keyset)
            .await
            .unwrap_err();
        assert_eq!(refusal(&error).field(), Some("age"));
        assert_eq!(generates.load(Ordering::SeqCst), 0);
    }
}

mod batches {
    use super::*;

    /// A batch of values of one field, in one `Planned`, is one key request
    /// each way. Each value has its own node, in order, and an SQL null has
    /// none. The batch runs under the call's context, as a batch of rows
    /// does, and its nodes open inside whole rows.
    #[tokio::test]
    async fn a_batch_is_one_key_request() {
        let (cipher, generates, retrieves) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("nickname").unwrap();
        let batch = vec![frame("ada"), frame(None::<String>), frame("grace")];
        let nodes: Vec<Option<StackCipherText>> = Planned::new(&one, batch)
            .encrypt_into_with_context(&keyset, Scope::new(42u64))
            .await
            .unwrap();
        assert_eq!(generates.load(Ordering::SeqCst), 1);
        assert_eq!(
            nodes.iter().map(Option::is_some).collect::<Vec<_>>(),
            [true, false, true]
        );
        let copies: Vec<Option<StackCipherText>> =
            nodes.iter().map(|n| n.as_ref().map(copy)).collect();
        let opened: Vec<OwnedFrame> = Vec::<OwnedFrame>::decrypt_from_with_context(
            Planned::new(&one, nodes),
            &keyset,
            Scope::new(42u64),
        )
        .await
        .unwrap();
        assert_eq!(retrieves.load(Ordering::SeqCst), 1);
        assert_eq!(
            opened.iter().map(json).collect::<Vec<_>>(),
            [
                serde_json::json!("ada"),
                serde_json::Value::Null,
                serde_json::json!("grace"),
            ]
        );

        // Each node of the batch is the node the field has in a whole row
        // under the same scope.
        let ada = values(false)
            .into_iter()
            .map(|(key, value)| match key {
                "nickname" => (key, frame("ada")),
                _ => (key, value),
            })
            .collect();
        let stored: StackCipherText = Planned::new(&plan, object(ada))
            .encrypt_into_with_context(&keyset, Scope::new(42u64))
            .await
            .unwrap();
        let in_row = node_of(&stored, "nickname").unwrap();
        let first = copies[0].as_ref().unwrap();
        assert_eq!(outputs(first), outputs(&in_row), "the same terms");
        let mixed = with_node(&stored, "nickname", copy(first));
        let back = OwnedFrame::decrypt_from_with_context(
            Planned::new(&plan, mixed),
            &keyset,
            Scope::new(42u64),
        )
        .await
        .unwrap();
        assert_eq!(json(&back)["nickname"], "ada");
    }

    /// An empty batch makes no key request, and a value in a batch that
    /// does not fit the field is refused, naming the field, before any key
    /// is requested.
    #[tokio::test]
    async fn an_empty_batch_and_a_refused_value() {
        let (cipher, generates, retrieves) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("age").unwrap();
        let none: Vec<Option<StackCipherText>> = Planned::new(&one, Vec::<OwnedFrame>::new())
            .encrypt_into(&keyset)
            .await
            .unwrap();
        assert!(none.is_empty());
        let opened = Vec::<OwnedFrame>::decrypt_from(
            Planned::new(&one, Vec::<Option<StackCipherText>>::new()),
            &keyset,
        )
        .await
        .unwrap();
        assert!(opened.is_empty());
        let error = Planned::new(&one, vec![frame(36u32), frame("thirty-six marker")])
            .encrypt_into::<Vec<Option<StackCipherText>>, _>(&keyset)
            .await
            .unwrap_err();
        assert_eq!(refusal(&error).reason(), Some(Reason::FieldType));
        assert_eq!(refusal(&error).field(), Some("age"));
        assert!(!error.to_string().contains("marker"));
        assert_eq!(generates.load(Ordering::SeqCst), 0);
        assert_eq!(retrieves.load(Ordering::SeqCst), 0);
    }

    /// Wiping a batch wipes each of its values: each frame becomes a null.
    /// A null of a `"null": "sql"` field has no node, so the wiped batch
    /// encrypts to no nodes.
    #[tokio::test]
    async fn wiping_a_batch_wipes_each_value() {
        use zeroize::Zeroize as _;
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("nickname").unwrap();
        let mut planned = Planned::new(&one, vec![frame("ada"), frame("grace")]);
        planned.zeroize();
        let nodes: Vec<Option<StackCipherText>> = planned.encrypt_into(&keyset).await.unwrap();
        assert_eq!(
            nodes.iter().map(Option::is_some).collect::<Vec<_>>(),
            [false, false]
        );
    }

    /// The borrowed form of a batch copies the values the caller keeps, and
    /// gives the same nodes.
    #[tokio::test]
    async fn a_borrowed_batch_encrypts_as_an_owned_one() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("email").unwrap();
        let planned = Planned::new(
            &one,
            vec![frame("ada@example.com"), frame("grace@example.com")],
        );
        let description = <Vec<Option<StackCipherText>> as EncryptTarget<
            Planned<'_, OneFieldPlan, Vec<OwnedFrame>>,
        >>::encryption();
        let borrowed: Vec<Option<StackCipherText>> = keyset
            .run(description, &planned, OptionalContext::omitted())
            .await
            .unwrap();
        let owned: Vec<Option<StackCipherText>> = planned.encrypt_into(&keyset).await.unwrap();
        assert_eq!(
            borrowed
                .iter()
                .map(|n| outputs(n.as_ref().unwrap()))
                .collect::<Vec<_>>(),
            owned
                .iter()
                .map(|n| outputs(n.as_ref().unwrap()))
                .collect::<Vec<_>>(),
        );
    }
}

mod contexts {
    use super::*;

    /// A plan has a scope in its fields' context and a binding of its own.
    /// The call adds a scope and a binding. The field alone and the row
    /// open each other only under the same context.
    #[tokio::test]
    async fn the_plans_and_the_calls_scopes_and_bindings_apply() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan_of(serde_json::json!({
            "bind": [9],
            "email": {
                "context": [["users", "email"], "eu"], "outputs": ["c", "eq"], "type": "string"
            },
            "age": { "context": [["users", "age"], "eu"], "outputs": ["c"], "type": "uint32" },
        }));
        let context = || Scope::new(42u64).bind(7u128);
        let source = object(vec![
            ("email", frame("ada@example.com")),
            ("age", frame(36u32)),
        ]);
        let stored: StackCipherText = Planned::new(&plan, source)
            .encrypt_into_with_context(&keyset, context())
            .await
            .unwrap();
        let one = plan.one_field("email").unwrap();
        let alone: Option<StackCipherText> = Planned::new(&one, frame("ada@example.com"))
            .encrypt_into_with_context(&keyset, context())
            .await
            .unwrap();
        let alone = alone.unwrap();
        let in_row = node_of(&stored, "email").unwrap();
        assert_eq!(outputs(&alone), outputs(&in_row), "the same term");

        let opened = OwnedFrame::decrypt_from_with_context(
            Planned::new(&one, copy(&in_row)),
            &keyset,
            context(),
        )
        .await
        .unwrap();
        assert_eq!(opened.frame(), frame("ada@example.com").frame());
        let mixed = with_node(&stored, "email", copy(&alone));
        let back =
            OwnedFrame::decrypt_from_with_context(Planned::new(&plan, mixed), &keyset, context())
                .await
                .unwrap();
        assert_eq!(json(&back)["email"], "ada@example.com");

        // Under another binding, or with none, the node opens nothing.
        assert!(OwnedFrame::decrypt_from_with_context(
            Planned::new(&one, copy(&alone)),
            &keyset,
            Scope::new(42u64).bind(8u128),
        )
        .await
        .is_err());
        assert!(OwnedFrame::decrypt_from_with_context(
            Planned::new(&one, copy(&alone)),
            &keyset,
            Scope::new(42u64),
        )
        .await
        .is_err());
        assert!(
            OwnedFrame::decrypt_from(Planned::new(&one, alone), &keyset)
                .await
                .is_err(),
            "no context opens nothing"
        );
    }

    /// A node is bound to its field: another field's node opens nothing.
    #[tokio::test]
    async fn another_fields_node_opens_nothing() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let email = plan.one_field("email").unwrap();
        let bio = plan.one_field("bio").unwrap();
        let node = encrypt_alone(&keyset, &email, frame("ada@example.com"))
            .await
            .unwrap();
        let CipherText::Map(outputs) = node else {
            panic!("a node")
        };
        let only_c = CipherText::Map(outputs.into_iter().filter(|(key, _)| key == "c").collect());
        let error = OwnedFrame::decrypt_from(Planned::new(&bio, only_c), &keyset)
            .await
            .unwrap_err();
        assert!(!matches!(error, Error::Input(_)), "{error}");
    }

    /// A call's context shows in the context of the field's leaf, as a
    /// row's does.
    #[tokio::test]
    async fn the_call_shows_the_fields_context() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("email").unwrap();
        let call: Pending<'_, Option<StackCipherText>, _> =
            Planned::new(&one, frame("ada")).encrypt_into_with_context(&keyset, Scope::new(42u64));
        stack_encrypt::assert_context!(call.context(), [["users", "email"], 42u64]);
        let _ = call.await.unwrap();
    }
}

mod refusals {
    use super::*;

    /// The plan error a refused `one_field` returns: its field and reason.
    fn refused(plan: &record::Plan, name: &str) -> (Option<String>, Option<Reason>) {
        let error = plan.one_field(name).unwrap_err();
        assert!(matches!(error, dynamic::Error::Plan { .. }), "{error:?}");
        (error.field().map(str::to_owned), error.reason())
    }

    #[test]
    fn a_name_the_plan_does_not_declare_is_refused() {
        assert_eq!(
            refused(&plan(), "phone"),
            (Some("phone".to_owned()), Some(Reason::NoSuchField))
        );
    }

    #[test]
    fn a_passthrough_field_is_refused() {
        assert_eq!(
            refused(&plan(), "id"),
            (Some("id".to_owned()), Some(Reason::PassthroughField))
        );
    }

    /// Every field of a plan that takes its context from a field of each
    /// record is refused, the context field too.
    #[test]
    fn a_plan_with_a_context_field_is_refused() {
        let plan = plan_of(serde_json::json!({
            "context_field": "tenant",
            "tenant": { "context": ["tenant"], "outputs": ["passthrough"] },
            "email": { "context": ["email"], "outputs": ["c", "eq"], "type": "string" },
        }));
        for name in ["email", "tenant"] {
            assert_eq!(
                refused(&plan, name),
                (Some(name.to_owned()), Some(Reason::ContextFromRecord))
            );
        }
    }

    /// An index-only field encrypts alone to its terms, and its decrypt is
    /// refused before any key is requested: a term is one-way.
    #[tokio::test]
    async fn an_index_only_field_has_nothing_to_decrypt() {
        let (cipher, _, retrieves) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("lookup").unwrap();
        let node: Option<StackCipherText> = Planned::new(&one, frame("ada"))
            .encrypt_into(&keyset)
            .await
            .unwrap();
        let node = node.unwrap();
        assert_eq!(outputs(&node).keys().collect::<Vec<_>>(), ["eq"]);
        let error = OwnedFrame::decrypt_from(Planned::new(&one, node), &keyset)
            .await
            .unwrap_err();
        assert_eq!(refusal(&error).reason(), Some(Reason::IndexOnly));
        assert_eq!(refusal(&error).field(), Some("lookup"));
        assert_eq!(retrieves.load(Ordering::SeqCst), 0);
    }

    /// A value of another type is refused, naming the field and not the
    /// value, before any key is requested.
    #[tokio::test]
    async fn a_value_of_another_type_is_refused_without_its_plaintext() {
        let (cipher, generates, _) = common::counting_cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("age").unwrap();
        let error = Planned::new(&one, frame("thirty-six marker"))
            .encrypt_into::<Option<StackCipherText>, _>(&keyset)
            .await
            .unwrap_err();
        assert_eq!(refusal(&error).reason(), Some(Reason::FieldType));
        assert_eq!(refusal(&error).field(), Some("age"));
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("marker"), "{text}");
        }
        assert_eq!(generates.load(Ordering::SeqCst), 0);
    }

    /// A node of the wrong shape is refused as a stored row's field is.
    #[tokio::test]
    async fn a_node_with_no_ciphertext_is_refused() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = plan();
        let one = plan.one_field("email").unwrap();
        let error = OwnedFrame::decrypt_from(Planned::new(&one, CipherText::Map(vec![])), &keyset)
            .await
            .unwrap_err();
        assert_eq!(refusal(&error).reason(), Some(Reason::NoCiphertextNode));
        assert_eq!(refusal(&error).field(), Some("email"));
    }

    /// Neither the plan nor a value under it prints the value.
    #[test]
    fn debug_prints_no_value() {
        let plan = plan();
        let one = plan.one_field("email").unwrap();
        assert!(format!("{one:?}").contains("email"));
        let planned = Planned::new(&one, frame("marker@example.com"));
        assert!(!format!("{planned:?}").contains("marker"));
        assert_eq!(one.name(), "email");
        assert_eq!(one.field().field_type(), Some(ValueKind::String));
    }
}

/// A field that names an EQL type: the resolver runs it alone as it does
/// in a whole row.
mod targets {
    use super::*;

    /// A resolver with one type, `Text`, that seals a string under the
    /// field's column and the plan's parts, and stores the leaf's bytes.
    struct OneType;

    fn column(label: &Label) -> NonEmpty<Label> {
        NonEmpty::from(label.clone())
    }

    impl TargetResolver for OneType {
        fn targets(&self) -> Vec<TargetDescriptor> {
            vec![TargetDescriptor::new(
                "Text",
                "text",
                "",
                Some(ValueKind::String),
                "public.text",
                vec![],
                None,
                None,
                true,
                None,
            )]
        }
        fn encrypt<'a, K: 'static>(
            &self,
            _: &str,
            _: Option<&dynamic::TargetOptions>,
            keyset: &'a KeysetCipher<'_, K>,
            label: &Label,
            parts: &DeclaredContext,
            plaintext: Frame<'_>,
        ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
            let text: String = recipher_frame::serde::from_slice(plaintext.as_bytes()).unwrap();
            let context = AeadContext::from(parts.clone().under(column(label)));
            Ok(text
                .encrypt_into_with_context::<StackCipherText, K>(keyset, context)
                .try_map(|sealed| match sealed {
                    CipherText::Single(leaf) => Ok(leaf.to_bytes()),
                    _ => Err(Error::UnsupportedShape),
                }))
        }
        fn decrypt<'a, K: 'static>(
            &self,
            _: &str,
            cipher: &'a StackCipher<K>,
            label: &Label,
            parts: &DeclaredContext,
            stored: &[u8],
        ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
            let leaf = SealedValue::from_bytes(stored).unwrap();
            let context = AeadContext::from(parts.clone().under(column(label)));
            let opening: Decryption<String, K> =
                stack_encrypt::target::open(CipherText::Single(leaf), context);
            Ok(cipher
                .run_decryption(opening)
                .try_map(|text| Ok(OwnedFrame::of(text.as_str()).unwrap())))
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
            unreachable!("these tests do not query")
        }
    }

    fn target_plan() -> record::Plan {
        let declaration = recipher_frame::serde::to_vec(&serde_json::json!({
            "email": { "context": [["users", "email"], "eu"], "target": "Text" },
            "age": { "context": [["users", "age"], "eu"], "outputs": ["c"], "type": "uint32" },
        }))
        .unwrap();
        record::plan_with(declaration.as_protected_ref(), &OneType).unwrap()
    }

    #[tokio::test]
    async fn a_target_field_alone_and_in_a_row_open_each_other() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = target_plan();
        let source = object(vec![
            ("email", frame("ada@example.com")),
            ("age", frame(36u32)),
        ]);
        let stored: StackCipherText = Planned::with_resolver(&plan, source, OneType)
            .encrypt_into_with_context(&keyset, Scope::new(42u64))
            .await
            .unwrap();
        let one = plan.one_field("email").unwrap();
        let alone: Option<StackCipherText> =
            Planned::with_resolver(&one, frame("ada@example.com"), OneType)
                .encrypt_into_with_context(&keyset, Scope::new(42u64))
                .await
                .unwrap();
        let alone = alone.unwrap();
        assert_eq!(
            outputs(&alone).keys().collect::<Vec<_>>(),
            [record::EQL_KEY],
            "the EQL value alone"
        );

        let in_row = node_of(&stored, "email").unwrap();
        let opened = OwnedFrame::decrypt_from_with_context(
            Planned::with_resolver(&one, in_row, OneType),
            &keyset,
            Scope::new(42u64),
        )
        .await
        .unwrap();
        assert_eq!(opened.frame(), frame("ada@example.com").frame());

        let mixed = with_node(&stored, "email", copy(&alone));
        let back = OwnedFrame::decrypt_from_with_context(
            Planned::with_resolver(&plan, mixed, OneType),
            &keyset,
            Scope::new(42u64),
        )
        .await
        .unwrap();
        assert_eq!(json(&back)["email"], "ada@example.com");

        // The scope is part of the EQL value's context too.
        assert!(
            OwnedFrame::decrypt_from(Planned::with_resolver(&one, alone, OneType), &keyset)
                .await
                .is_err()
        );
    }

    /// With no resolver, the field's type cannot run. The call is refused.
    #[tokio::test]
    async fn a_target_field_needs_its_resolver() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = target_plan();
        let one = plan.one_field("email").unwrap();
        let error = Planned::new(&one, frame("ada@example.com"))
            .encrypt_into::<Option<StackCipherText>, _>(&keyset)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Input(_)), "{error}");
    }
}
