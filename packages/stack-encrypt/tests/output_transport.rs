//! An output as transport bytes, and back.
//!
//! `write_transport` writes the typed output of a declaration.
//! `DynamicDeclaration::read_transport` reads it for `decrypt_typed`. These
//! tests check three things:
//!
//! - the bytes are the bytes that the tree route gives for the same value, so
//!   a reader of the bytes sees no difference;
//! - each declaration in the data reads its own output back;
//! - a host that sends and keeps only bytes can encrypt and decrypt.
#![cfg(feature = "dynamic")]

mod common;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use common::{deterministic_cipher, hex, on_a_small_stack, recording_cipher};
use proptest::prelude::*;
use recipher_frame::{encode_ciphertext, TransportNode};
use serde::Serialize;
use serde_json::json;
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::frame::{self, Frame, OwnedFrame};
use stack_encrypt::dynamic::{
    write_transport, DynamicDeclaration, DynamicGivenValues, DynamicOutput,
};
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ope, ore, passthrough, record, sequence, Declaration as _,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::OreBlockTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::{Encrypted, Tree, UnderContext};
use stack_encrypt::value::{Date, Decimal, Timestamp};
use stack_encrypt::{
    segment, CipherText, Encrypt, Error, SealedValue, StackCipher, StackCipherText,
};
use vitaminc_protected::{Buffer, Controlled as _};

/// The data `data`, read from a frame as a language SDK sends it.
fn declaration(data: &serde_json::Value) -> DynamicDeclaration {
    let bytes = frame::serde::to_vec(data).expect("the data has a frame");
    frame::serde::from_slice(bytes.risky_ref()).expect("the data is a declaration")
}

fn tenant_42() -> DynamicGivenValues {
    serde_json::from_value(json!({ "partition": { "tenant_id": 42 } }))
        .expect("the data has the values of a call")
}

/// The seed of each deterministic cipher. Two ciphers of one seed have the
/// same data keys, in the same order.
const SEED: [u8; 32] = [7; 32];

fn shown(bytes: &Buffer) -> String {
    hex(bytes.risky_ref())
}

/// Each sealed value in `node`, in the order of the bytes.
fn sealed_in(node: TransportNode<'_>) -> Vec<SealedValue> {
    match node {
        TransportNode::Single(bytes) => {
            vec![SealedValue::from_bytes(bytes).expect("the leaf is a sealed value")]
        }
        TransportNode::Sequence(elements) => elements.into_iter().flat_map(sealed_in).collect(),
        TransportNode::Map(entries) => entries
            .into_iter()
            .flat_map(|(_, node)| sealed_in(node))
            .collect(),
        _ => Vec::new(),
    }
}

/// `tree`, with the next of `sealed` in the place of each of its leaves.
///
/// The two leaves are for the same value under the same data key. The nonce
/// of the local ciphertext is random. So they differ in that nonce, and in the
/// bytes that the nonce changes.
fn with_leaves(
    tree: StackCipherText,
    sealed: &mut std::vec::IntoIter<SealedValue>,
) -> StackCipherText {
    match tree {
        CipherText::Single(leaf) => {
            let other = sealed.next().expect("there is a leaf for each leaf");
            let (keyset, iv, tag, local) = leaf.into_parts();
            let (other_keyset, other_iv, other_tag, other_local) = other.clone().into_parts();
            assert_eq!(
                (keyset, iv, tag, local.len()),
                (other_keyset, other_iv, other_tag, other_local.len()),
                "the two leaves should have one data key and one length"
            );
            CipherText::Single(other)
        }
        CipherText::Sequence(elements) => CipherText::Sequence(
            elements
                .into_iter()
                .map(|element| with_leaves(element, sealed))
                .collect(),
        ),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(key, node)| (key, with_leaves(node, sealed)))
                .collect(),
        ),
        other => other,
    }
}

/// Checks that `written` is what the codec of whole trees writes for `tree`,
/// with the sealed values of `written` in it.
#[track_caller]
fn assert_written_as(written: &Buffer, tree: StackCipherText, what: &str) {
    let root = TransportNode::parse(written.risky_ref()).expect("the bytes are one ciphertext");
    let mut sealed = sealed_in(root).into_iter();
    let tree = with_leaves(tree, &mut sealed);
    assert!(
        sealed.next().is_none(),
        "{what}: no leaf should be left over"
    );
    let mut of_the_tree = Vec::new();
    encode_ciphertext(&tree, &mut of_the_tree).expect("the codec writes the tree");

    assert_eq!(shown(written), hex(&of_the_tree), "{what}");
}

#[derive(Clone, Encrypt)]
struct User {
    id: u64,
    email: String,
    age: u32,
    tags: Vec<String>,
}

fn ada() -> User {
    User {
        id: 7,
        email: "ada@example.com".to_owned(),
        age: 36,
        tags: vec!["admin".to_owned(), "staff".to_owned()],
    }
}

/// The record of a [`User`]. `$labelled` is applied to each path segment.
/// `$partition` is the partition and the bind of the record.
macro_rules! user {
    ($labelled:expr, $($partition:tt)*) => {
        record()
            .path($labelled(segment!("users")))
            $($partition)*
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .index(ore::<String>())
                    .index(matching())
                    .path($labelled(segment!("email"))),
            )
            .field(
                "age",
                ciphertext().of::<u32>().index(ope::<u32>()).path($labelled(segment!("age"))),
            )
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path($labelled(segment!("tags")))),
            )
    };
}

/// The tree route and the typed route each seal the value with a new cipher of
/// one seed. So everything can be compared but the random nonce of each leaf.
mod given_the_same_value_on_the_tree_route {
    use super::*;

    fn itself<T>(segment: T) -> T {
        segment
    }

    #[tokio::test]
    async fn writes_the_same_bytes_for_a_record_with_no_label() {
        let (one, other) = (
            deterministic_cipher(SEED).await,
            deterministic_cipher(SEED).await,
        );
        let data = DynamicDeclaration::from_declaration(user!(itself,)).expect("it has data");

        let tree = user!(itself,)
            .encrypt(ada(), &one.default_keyset())
            .await
            .expect("the tree route should encrypt");
        let typed = data
            .encrypt(ada(), &other.default_keyset())
            .typed()
            .await
            .expect("the data should encrypt");

        let bytes = write_transport(typed).expect("the output has transport bytes");
        assert_written_as(
            &bytes,
            tree,
            "the bytes should not say which route made them",
        );
    }

    #[tokio::test]
    async fn writes_the_same_bytes_for_a_record_with_a_given_label_and_a_labelled_path() {
        let (one, other) = (
            deterministic_cipher(SEED).await,
            deterministic_cipher(SEED).await,
        );
        macro_rules! labelled {
            () => {
                user!(
                    label,
                    .partition(label(given::<TenantId<u64>>()))
                    .bind(label(UniqueId(9u64)))
                )
            };
        }
        let data = DynamicDeclaration::from_declaration(labelled!()).expect("it has data");

        let tree = labelled!()
            .encrypt(ada(), &one.default_keyset())
            .with_partition(TenantId(42u64))
            .await
            .expect("the tree route should encrypt");
        let typed = data
            .encrypt(ada(), &other.default_keyset())
            .typed()
            .with_given(tenant_42())
            .await
            .expect("the data should encrypt");

        let bytes = write_transport(typed).expect("the output has transport bytes");
        assert_written_as(
            &bytes,
            tree,
            "each field should have a copy of each label, in the same order",
        );
    }

    #[tokio::test]
    async fn writes_the_same_bytes_for_the_output_of_a_static_declaration() {
        let (one, other) = (
            deterministic_cipher(SEED).await,
            deterministic_cipher(SEED).await,
        );

        let tree = user!(label, .partition(label(TenantId(42u64))))
            .encrypt(ada(), &one.default_keyset())
            .await
            .expect("the tree route should encrypt");
        let typed = user!(label, .partition(label(TenantId(42u64))))
            .encrypt(ada(), &other.default_keyset())
            .typed()
            .await
            .expect("the typed route should encrypt");

        let bytes = write_transport(typed).expect("the output has transport bytes");
        assert_written_as(&bytes, tree, "one visitor writes both forms of an output");
    }

    /// What each route gives for `value` under the declaration in `data`: the
    /// transport bytes of the typed output, and the tree.
    async fn on_each_route<VALUE>(
        data: &serde_json::Value,
        value: VALUE,
    ) -> (Buffer, StackCipherText)
    where
        VALUE: Encrypt,
    {
        let value = OwnedFrame::of(value).expect("the value has a frame");
        let (one, other) = (
            deterministic_cipher(SEED).await,
            deterministic_cipher(SEED).await,
        );

        let tree = declaration(data)
            .encrypt(value.frame(), &one.default_keyset())
            .await
            .unwrap_or_else(|refused| panic!("{data} should encrypt, got: {refused:?}"));
        let typed = declaration(data)
            .encrypt(value.frame(), &other.default_keyset())
            .typed()
            .await
            .unwrap_or_else(|refused| panic!("{data} should encrypt, got: {refused:?}"));

        let bytes = write_transport(typed).expect("the output has transport bytes");
        (bytes, tree)
    }

    /// Checks the bytes of one value, under the declaration in `data`.
    async fn assert_same_bytes<VALUE>(data: serde_json::Value, value: VALUE)
    where
        VALUE: Encrypt,
    {
        let (bytes, tree) = on_each_route(&data, value).await;
        assert_written_as(&bytes, tree, &format!("the bytes of {data}"));
    }

    /// Calls `$check!` with the kind, the type, and a value of each type that
    /// an order index takes.
    macro_rules! for_each_order_type {
        ($check:ident) => {
            $check!("int16", i16, -7i16);
            $check!("uint16", u16, 7u16);
            $check!("int32", i32, -7i32);
            $check!("uint32", u32, 7u32);
            $check!("int64", i64, -7i64);
            $check!("uint64", u64, 7u64);
            $check!("int128", i128, -7i128);
            $check!("uint128", u128, 7u128);
            $check!("float32", f32, 1.5f32);
            $check!("float64", f64, -1.5f64);
            $check!("string", String, "Ada");
            $check!("date", Date, Date::new(jiff::civil::date(2026, 12, 7)));
            $check!(
                "timestamp",
                Timestamp,
                Timestamp::new(jiff::Timestamp::new(7, 5).expect("in range")).expect("in range")
            );
            $check!(
                "decimal",
                Decimal,
                Decimal::new(rust_decimal::Decimal::new(705, 2))
            );
        };
    }

    /// The data of a ciphertext of `kind`, with the order index of `scheme`.
    fn ordered(scheme: &str, kind: &str) -> serde_json::Value {
        json!({ "ciphertext": {
            "path": ["v"],
            "plaintext": { "kind": kind },
            "index": [{ scheme: kind }],
        } })
    }

    #[tokio::test]
    async fn writes_the_same_bytes_for_each_type_of_an_ore_and_an_ope_index() {
        macro_rules! check {
            ($kind:literal, $type:ty, $value:expr) => {
                assert_same_bytes(ordered("ore", $kind), $value).await;
                assert_same_bytes(ordered("ope", $kind), $value).await;
            };
        }
        for_each_order_type!(check);
    }

    /// The right half of a block ORE term is random. So two terms of one value
    /// have other bytes. Their length is the same, and they compare as equal.
    #[tokio::test]
    async fn writes_a_block_ore_term_of_each_type_under_the_same_key() {
        macro_rules! check {
            ($kind:literal, $type:ty, $value:expr) => {
                let (bytes, tree) = on_each_route(&ordered("ore_block", $kind), $value).await;
                let root = TransportNode::parse(bytes.risky_ref()).expect("one ciphertext");
                let (TransportNode::Map(written), CipherText::Map(tree)) = (root, tree) else {
                    panic!("one value is a map")
                };
                match (&written[..], &tree[..]) {
                    (
                        [("c", _), (key, TransportNode::Term(term))],
                        [_, (tree_key, CipherText::Term(tree_term))],
                    ) => {
                        assert_eq!(key, tree_key, "the key of a term of {}", $kind);
                        assert_eq!(term.len(), tree_term.as_bytes().len(), "{}", $kind);
                        let read = |bytes: &[u8]| {
                            OreBlockTerm::<$type>::try_from(bytes).expect("the term is block ORE")
                        };
                        assert_eq!(
                            read(term).compare(&read(tree_term.as_bytes())),
                            Some(Ordering::Equal),
                            "the two terms of {} are of one value",
                            $kind
                        );
                    }
                    other => panic!("a ciphertext, then a term, got: {other:?}"),
                }
            };
        }
        for_each_order_type!(check);
    }

    #[tokio::test]
    async fn writes_the_same_bytes_for_a_null_and_for_other_shapes() {
        let age = json!({ "ciphertext": {
            "path": ["age"],
            "plaintext": { "kind": "uint32", "nullable": true },
            "index": [{ "ore": "uint32" }],
        } });
        let id = json!({ "passthrough": { "plaintext": { "kind": "uint64" } } });

        assert_same_bytes(age.clone(), None::<u32>).await;
        assert_same_bytes(
            json!({ "sequence": { "each": age } }),
            vec![Some(7u32), None],
        )
        .await;
        assert_same_bytes(json!({ "sequence": { "each": id } }), Vec::<u64>::new()).await;
        assert_same_bytes(id, 7u64).await;
    }

    /// A label of each form that a value in the data has. A frame keeps the
    /// width of an integer, and it has bytes.
    #[tokio::test]
    async fn writes_the_same_bytes_for_each_form_of_a_label() {
        #[derive(Serialize)]
        struct Values<T> {
            partition: BTreeMap<&'static str, T>,
        }
        async fn assert_same<T>(value: T)
        where
            T: Serialize,
        {
            let partition = BTreeMap::from([("tenant_id", value)]);
            let bytes = frame::serde::to_vec(&Values { partition }).expect("it has a frame");
            let given: DynamicGivenValues =
                frame::serde::from_slice(bytes.risky_ref()).expect("they are values of a call");
            let email = declaration(&json!({ "ciphertext": {
                "path": ["email"],
                "partition": { "label": { "given": "tenant_id" } },
                "plaintext": { "kind": "string" },
            } }));
            let (one, other) = (
                deterministic_cipher(SEED).await,
                deterministic_cipher(SEED).await,
            );

            let tree = email
                .clone()
                .encrypt("Ada", &one.default_keyset())
                .with_given(given.clone())
                .await
                .expect("the tree route should encrypt");
            let typed = email
                .encrypt("Ada", &other.default_keyset())
                .typed()
                .with_given(given)
                .await
                .expect("the data should encrypt");

            let bytes = write_transport(typed).expect("the output has transport bytes");
            assert_written_as(&bytes, tree, "the label in the bytes");
        }

        assert_same(7u8).await;
        assert_same(-7i16).await;
        assert_same(7u32).await;
        assert_same(u128::MAX).await;
        assert_same("acme").await;
        assert_same(serde_bytes::Bytes::new(b"acme")).await;
        assert_same(("acme", 7u32, ["eu"])).await;
    }
}

/// What a guest of a language SDK does. The host sends a declaration, the
/// values of the call, and a value, each as a frame. It keeps the bytes, and
/// sends them back to decrypt.
mod given_a_host_that_sends_only_bytes {
    use super::*;

    fn users() -> Buffer {
        let data = json!({ "sequence": { "each": { "record": {
            "path": { "label": ["users"] },
            "partition": { "label": { "given": "tenant_id" } },
            "fields": [
                { "name": "id", "declaration": { "passthrough": {
                    "plaintext": { "kind": "uint64" },
                } } },
                { "name": "email", "declaration": { "ciphertext": {
                    "path": { "label": ["email"] },
                    "plaintext": { "kind": "string" },
                    "index": ["equality", { "ore": "string" }, "matching"],
                } } },
            ],
        } } } });
        frame::serde::to_vec(&data).expect("the data has a frame")
    }

    fn rows() -> OwnedFrame {
        #[derive(Encrypt)]
        struct Row {
            id: u64,
            email: &'static str,
        }
        OwnedFrame::of(vec![
            Row {
                id: 7,
                email: "ada@example.com",
            },
            Row {
                id: 8,
                email: "grace@example.com",
            },
        ])
        .expect("the rows have a frame")
    }

    fn read(data: &Buffer) -> DynamicDeclaration {
        frame::serde::from_slice(data.risky_ref()).expect("the frame is a declaration")
    }

    #[tokio::test]
    async fn opens_the_bytes_into_the_frame_that_it_sent() {
        let (cipher, _) = recording_cipher().await;
        let rows = rows();
        let value = Frame::parse(rows.frame().as_bytes()).expect("the value is a frame");

        let output = read(&users())
            .encrypt(value, &cipher.default_keyset())
            .typed()
            .with_given(tenant_42())
            .await
            .expect("the rows should encrypt");
        let kept = write_transport(output).expect("the output has transport bytes");

        let users = read(&users());
        let output = users
            .read_transport(kept.risky_ref())
            .expect("the bytes are the output of the declaration");
        let opened: OwnedFrame = users
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the rows should open");

        assert_eq!(
            opened.frame().as_bytes(),
            rows.frame().as_bytes(),
            "the host should have its value back"
        );
    }

    #[tokio::test]
    async fn refuses_the_rows_of_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let output = read(&users())
            .encrypt(rows(), &cipher.default_keyset())
            .typed()
            .with_given(tenant_42())
            .await
            .expect("the rows should encrypt");
        let kept = write_transport(output).expect("the output has transport bytes");

        let users = read(&users());
        let output = users
            .read_transport(kept.risky_ref())
            .expect("the bytes are the output of the declaration");
        let refused: Result<OwnedFrame, _> = users
            .decrypt_typed(output, &cipher)
            .expect(TenantId(43u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the rows are of the tenant 42, got: {refused:?}"
        );
        let sent = sent.lock().expect("the lock");
        assert!(sent.retrieve.is_empty(), "no key should be asked for");
    }
}

/// Bytes that an attacker wrote in the store.
mod given_bytes_that_are_very_deep_or_very_wide {
    use recipher_frame::{write_nodes, CodecError, NodeWriter, WrittenNode, MAX_DEPTH};

    use super::*;

    /// A value in the clear in `levels` sequences, as transport bytes.
    fn in_sequences(levels: usize) -> Vec<u8> {
        let clear = write_nodes(clear_number).expect("the value is written");
        let mut bytes = [3, 1, 0, 0, 0].repeat(levels);
        bytes.extend_from_slice(clear.risky_ref());
        bytes
    }

    fn clear_number(node: NodeWriter<'_>) -> Result<WrittenNode<'_>, CodecError> {
        let number = OwnedFrame::of(7u64).expect("a number has a frame");
        let mut outputs = node.map()?;
        outputs.entry("passthrough", |node| node.passthrough(number.frame()))?;
        outputs.end()
    }

    /// The declaration of a value in the clear in `levels` sequences.
    fn sequences(levels: usize) -> DynamicDeclaration {
        let number = json!({ "passthrough": { "plaintext": { "kind": "uint64" } } });
        let data = (0..levels).fold(number, |each, _| json!({ "sequence": { "each": each } }));
        serde_json::from_value(data).expect("the data is a declaration")
    }

    /// The map of the value is one level. The node and the frame of the value
    /// are two more.
    const DEEPEST: usize = MAX_DEPTH - 2;

    #[test]
    fn refuses_one_level_past_the_limit_and_a_million() {
        on_a_small_stack(|| async {
            let declaration = sequences(2);
            for levels in [DEEPEST + 1, 1_000_000] {
                let refused = declaration.read_transport(&in_sequences(levels));
                assert!(
                    matches!(
                        refused,
                        Err(Error::OpenedType {
                            expected: "a ciphertext in transport bytes"
                        })
                    ),
                    "{levels} levels should be refused by the codec"
                );
            }

            // At the limit, the codec takes the bytes. The declaration then
            // refuses them, because it is not so deep.
            let refused = declaration.read_transport(&in_sequences(DEEPEST));
            assert!(
                matches!(&refused, Err(Error::Input(refusal))
                    if refusal.reason() == Some(Reason::OutputsNotMap)),
                "the shape should be refused, got: {refused:?}"
            );
        });
    }

    #[test]
    fn reads_a_record_of_many_fields_and_a_sequence_of_many_values() {
        on_a_small_stack(|| async {
            let names: Vec<_> = (0..5_000).map(|place| format!("field_{place}")).collect();
            let number = json!({ "passthrough": { "plaintext": { "kind": "uint64" } } });
            let fields: Vec<_> = names
                .iter()
                .map(|name| json!({ "name": name, "declaration": number }))
                .collect();
            let wide = declaration(&json!({ "record": { "path": ["wide"], "fields": fields } }));
            let record = write_nodes(|root| {
                let mut map = root.map()?;
                for name in &names {
                    map.entry(name, clear_number)?;
                }
                map.end()
            })
            .expect("the record is written");
            let long = write_nodes(|root| {
                let mut sequence = root.sequence()?;
                for _ in 0..100_000 {
                    sequence.element(clear_number)?;
                }
                sequence.end()
            })
            .expect("the sequence is written");

            let Ok(Tree::UnderContext(record)) = wide.read_transport(record.risky_ref()) else {
                panic!("the record should be read")
            };
            let Ok(Tree::Sequence(elements)) = sequences(1).read_transport(long.risky_ref()) else {
                panic!("the sequence should be read")
            };

            assert!(
                matches!(*record.into_parts().2, Tree::Map(fields) if fields.len() == 5_000),
                "each field should be read"
            );
            assert_eq!(elements.len(), 100_000, "each element should be read");
        });
    }
}

/// A field that was moved from the record of another tenant.
mod given_copies_of_a_label_that_differ {
    use super::*;

    /// A record of a name and an email, for the tenant `tenant`.
    fn of_a_tenant() -> DynamicDeclaration {
        let field = |name: &str| {
            json!({ "name": name, "declaration": { "ciphertext": {
                "path": [name], "plaintext": { "kind": "string" },
            } } })
        };
        declaration(&json!({ "record": {
            "path": ["users"],
            "partition": { "label": { "given": "tenant_id" } },
            "fields": [field("name"), field("email")],
        } }))
    }

    /// The fields of a record of the tenant `tenant`, each with a copy of the
    /// label of the record, as the bytes have them.
    async fn fields(
        cipher: &StackCipher<common::RecordingSource>,
        tenant: u64,
    ) -> Vec<(String, DynamicOutput)> {
        let given = serde_json::from_value(json!({ "partition": { "tenant_id": tenant } }))
            .expect("the data has the values of a call");
        let user = BTreeMap::from([("name", "Ada"), ("email", "ada@example.com")]);
        let output = of_a_tenant()
            .encrypt(user, &cipher.default_keyset())
            .typed()
            .with_given(given)
            .await
            .expect("the record should encrypt");
        let Tree::UnderContext(under) = output else {
            panic!("a record has its context around it")
        };
        let (path, labels, inside) = under.into_parts();
        let Tree::Map(fields) = *inside else {
            panic!("a record is a map")
        };
        let in_its_context = |field| {
            let under = UnderContext::new(path.clone(), labels.clone(), Box::new(field));
            Tree::UnderContext(under)
        };
        fields
            .into_iter()
            .map(|(name, field)| (name, in_its_context(field)))
            .collect()
    }

    /// The record with the name of the tenant 42 and the email of the tenant
    /// 43, opened for the tenant `expected`.
    async fn opened_for(expected: u64) -> (Result<OwnedFrame, Error>, usize) {
        let (cipher, sent) = recording_cipher().await;
        let mut mixed = fields(&cipher, 42).await;
        mixed[1] = fields(&cipher, 43).await.remove(1);
        let kept = write_transport(Tree::Map(mixed)).expect("the output has transport bytes");

        let output = of_a_tenant()
            .read_transport(kept.risky_ref())
            .expect("the copies are not compared");
        let opened = of_a_tenant()
            .decrypt_typed(output, &cipher)
            .expect(TenantId(expected))
            .await;
        let asked = sent.lock().expect("the lock").retrieve.len();
        (opened, asked)
    }

    #[tokio::test]
    async fn the_record_has_the_first_and_the_moved_field_does_not_open() {
        let (opened, asked) = opened_for(42).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "the email was sealed for another tenant, got: {opened:?}"
        );
        assert!(asked > 0, "only the cipher finds the moved field");
    }

    #[tokio::test]
    async fn the_record_is_not_of_the_tenant_of_a_later_field() {
        let (opened, asked) = opened_for(43).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the record is of the tenant of its first field, got: {opened:?}"
        );
        assert_eq!(asked, 0, "the label is compared before any key request");
    }
}

mod given_any_declaration {
    use super::*;

    /// A value as a host has it.
    #[derive(Debug, Clone, Serialize)]
    #[serde(untagged)]
    enum Value {
        Null,
        Text(String),
        U32(u32),
        I64(i64),
        Bool(bool),
        Sequence(Vec<Value>),
        Record(BTreeMap<String, Value>),
    }

    /// The data of a declaration, and a value that it takes.
    type Case = (serde_json::Value, Value);

    /// A path of `segment`, as a label or not.
    fn path(segment: &str, labelled: bool) -> serde_json::Value {
        if labelled {
            json!({ "label": [segment] })
        } else {
            json!([segment])
        }
    }

    /// A partition or a bind of the kind `key`: none, or a value in the data,
    /// with or without a label.
    fn component(key: &'static str) -> impl Strategy<Value = Option<serde_json::Value>> {
        let value = prop_oneof![
            any::<u64>().prop_map(|number| json!(number)),
            "[a-z]{1,8}".prop_map(|text| json!(text)),
        ];
        prop_oneof![
            Just(None),
            (value, any::<bool>()).prop_map(move |(value, labelled)| {
                let value = json!({ key: value });
                Some(if labelled {
                    json!({ "label": value })
                } else {
                    value
                })
            }),
        ]
    }

    /// `data` with `value` under `key`, when there is a value.
    fn with(
        mut data: serde_json::Value,
        key: &str,
        value: Option<serde_json::Value>,
    ) -> serde_json::Value {
        if let Some(value) = value {
            data[key] = value;
        }
        data
    }

    /// The plaintext and the indexes of a ciphertext, and a value of it.
    fn plaintext() -> impl Strategy<Value = (serde_json::Value, serde_json::Value, Value)> {
        let text = prop_oneof![
            Just(json!([])),
            Just(json!(["equality"])),
            Just(json!(["matching", "equality"])),
            Just(json!([{ "ore": "string" }, "matching"])),
        ];
        let number = prop_oneof![
            Just(json!([])),
            Just(json!(["equality"])),
            Just(json!([{ "ore": "uint32" }])),
            Just(json!([{ "ope": "uint32" }])),
            Just(json!([{ "ore_block": "uint32" }])),
        ];
        prop_oneof![
            (text, "[a-zA-Z ]{0,24}").prop_map(|(index, text)| {
                (json!({ "kind": "string" }), index, Value::Text(text))
            }),
            (number, proptest::option::of(any::<u32>())).prop_map(|(index, number)| {
                let value = number.map_or(Value::Null, Value::U32);
                (json!({ "kind": "uint32", "nullable": true }), index, value)
            }),
            any::<i64>()
                .prop_map(|number| { (json!({ "kind": "int64" }), json!([]), Value::I64(number)) }),
            any::<bool>().prop_map(|flag| (
                json!({ "kind": "bool" }),
                json!([]),
                Value::Bool(flag)
            )),
        ]
    }

    /// A ciphertext at `name`, with `partition` and `bind`.
    fn ciphertext_with(
        name: String,
        labelled: bool,
        partition: Option<serde_json::Value>,
        bind: Option<serde_json::Value>,
    ) -> impl Strategy<Value = Case> {
        plaintext().prop_map(move |(plaintext, index, value)| {
            let data = json!({
                "path": path(&name, labelled), "plaintext": plaintext, "index": index,
            });
            let data = with(
                with(data, "partition", partition.clone()),
                "bind",
                bind.clone(),
            );
            (json!({ "ciphertext": data }), value)
        })
    }

    /// `each`, or a sequence of up to three values of it.
    fn maybe_in_a_sequence(
        each: impl Strategy<Value = Case> + Clone + 'static,
    ) -> impl Strategy<Value = Case> {
        // The values of a sequence need one declaration. So a sequence repeats
        // one value.
        prop_oneof![
            each.clone(),
            (each, 0..3usize).prop_map(|((data, value), count)| {
                let data = json!({ "sequence": { "each": data } });
                (data, Value::Sequence(vec![value; count]))
            }),
        ]
    }

    fn in_the_clear() -> impl Strategy<Value = Case> {
        any::<u32>().prop_map(|number| {
            let data = json!({ "passthrough": { "plaintext": { "kind": "uint32" } } });
            (data, Value::U32(number))
        })
    }

    fn one_value() -> impl Strategy<Value = Case> {
        let value = (
            any::<bool>(),
            component("tenant_id"),
            component("unique_id"),
        )
            .prop_flat_map(|(labelled, partition, bind)| {
                ciphertext_with("value".to_owned(), labelled, partition, bind)
            });
        prop_oneof![4 => value.boxed(), 1 => in_the_clear().boxed()]
    }

    /// A record of one to three fields. Its fields have no partition and no
    /// bind when the record has one.
    fn one_record() -> impl Strategy<Value = Case> {
        (
            any::<bool>(),
            component("tenant_id"),
            component("unique_id"),
            1..=3usize,
        )
            .prop_flat_map(|(labelled, partition, bind, count)| {
                let fields: Vec<_> = (0..count)
                    .map(|place| {
                        let name = format!("field_{place}");
                        let encrypted = ciphertext_with(name, labelled, None, None).boxed();
                        prop_oneof![
                            3 => maybe_in_a_sequence(encrypted).boxed(),
                            1 => in_the_clear().boxed(),
                        ]
                    })
                    .collect();
                fields.prop_map(move |fields| {
                    let names = (0..).map(|place| format!("field_{place}"));
                    let (data, values): (Vec<_>, BTreeMap<_, _>) = names
                        .zip(fields)
                        .map(|(name, (data, value))| {
                            (json!({ "name": name, "declaration": data }), (name, value))
                        })
                        .unzip();
                    let data = json!({ "path": path("record", labelled), "fields": data });
                    let data = with(
                        with(data, "partition", partition.clone()),
                        "bind",
                        bind.clone(),
                    );
                    (json!({ "record": data }), Value::Record(values))
                })
            })
    }

    fn case() -> impl Strategy<Value = Case> {
        let one = prop_oneof![one_value().boxed(), one_record().boxed()].boxed();
        maybe_in_a_sequence(one)
    }

    /// `output` with no term, as the reader gives it.
    fn without_terms(output: DynamicOutput) -> DynamicOutput {
        match output {
            Tree::Value(value) => {
                let (sealed, path, _, labels) = value.into_parts();
                Tree::Value(recipher_aead::output::Encrypted::from_parts(
                    sealed,
                    path,
                    Vec::new(),
                    labels,
                ))
            }
            Tree::Sequence(elements) => {
                Tree::Sequence(elements.into_iter().map(without_terms).collect())
            }
            Tree::Map(fields) => Tree::Map(
                fields
                    .into_iter()
                    .map(|(name, field)| (name, without_terms(field)))
                    .collect(),
            ),
            Tree::UnderContext(under) => {
                let (path, labels, inside) = under.into_parts();
                let inside = Box::new(without_terms(*inside));
                Tree::UnderContext(UnderContext::new(path, labels, inside))
            }
            clear @ Tree::Passthrough(_) => clear,
        }
    }

    async fn round_trip(data: serde_json::Value, value: Value) {
        let cipher = StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .expect("the cipher is built");
        let value = frame::serde::to_vec(&value).expect("the value has a frame");
        let value = Frame::parse(value.risky_ref()).expect("the value is a frame");
        let output = declaration(&data)
            .encrypt(value, &cipher.default_keyset())
            .typed()
            .await
            .unwrap_or_else(|refused| panic!("{data} should encrypt, got: {refused:?}"));
        let kept = write_transport(output.clone()).expect("the output has transport bytes");

        let read = declaration(&data)
            .read_transport(kept.risky_ref())
            .unwrap_or_else(|refused| panic!("{data} should read its output: {refused:?}"));

        let output = without_terms(output);
        assert_eq!(
            format!("{read:?}"),
            format!("{output:?}"),
            "each part should be where {data} states it"
        );
        let bytes_of = |output: &DynamicOutput| {
            shown(&write_transport(output.clone()).expect("the output has transport bytes"))
        };
        assert_eq!(bytes_of(&read), bytes_of(&output), "with the same bytes");

        let opened: OwnedFrame = declaration(&data)
            .decrypt_typed(read, &cipher)
            .await
            .unwrap_or_else(|refused| panic!("{data} should open, got: {refused:?}"));
        let directly: OwnedFrame = declaration(&data)
            .decrypt_typed(output, &cipher)
            .await
            .expect("the output should open with no bytes between");
        assert_eq!(
            opened.frame().as_bytes(),
            directly.frame().as_bytes(),
            "the value should be the one that was encrypted"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The output that is read is the output that was written, with no
        /// term, and it opens.
        #[test]
        fn reads_back_the_output_that_it_wrote((data, value) in case()) {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a runtime")
                .block_on(round_trip(data, value));
        }
    }
}

/// A static declaration and its data have one form of bytes.
#[tokio::test]
async fn a_static_output_of_one_value_is_read_as_data() {
    let (cipher, _) = recording_cipher().await;
    macro_rules! email {
        () => {
            ciphertext()
                .of::<String>()
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
        };
    }
    let output: Encrypted<String, _, _> = email!()
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .await
        .expect("text should encrypt");

    let bytes = write_transport(output).expect("the output has transport bytes");
    let data = DynamicDeclaration::from_declaration(email!()).expect("it has data");
    let read = data
        .read_transport(bytes.risky_ref())
        .expect("the bytes are the output of the same declaration");
    let opened: String = data
        .decrypt_typed(read, &cipher)
        .await
        .expect("the value should open");

    assert_eq!(opened, "ada@example.com", "one declaration has two forms");
}
