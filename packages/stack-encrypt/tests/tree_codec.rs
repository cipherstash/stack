//! The transport codec writes a tree of sealed values as it is.
//!
//! `SealedValue` writes its fields straight into the codec's output. These
//! tests compare those bytes with the bytes of the same tree with each leaf
//! replaced by `SealedValue::to_bytes`. They also read the bytes back with
//! `SealedValue::from_bytes` as each leaf's reader, and check that a leaf
//! it refuses is reported with its own error.

mod common;

use proptest::collection::vec;
use proptest::prelude::*;
use recipher_frame::{
    decode_ciphertext_with, encode_ciphertext, encoded_ciphertext_len, DecodeError,
};
use stack_encrypt::{
    CipherText, Node, PassthroughFrame, SealedValue, SealedValueError, StackCipherText, Term,
};
use uuid::Uuid;

/// The same tree with each leaf replaced by its frozen byte encoding,
/// `SealedValue::to_bytes`.
fn as_bytes(tree: &StackCipherText) -> Node<Vec<u8>> {
    match tree {
        CipherText::Single(leaf) => CipherText::Single(leaf.to_bytes()),
        CipherText::EmptySequence(leaf) => CipherText::EmptySequence(leaf.to_bytes()),
        CipherText::EmptyMap(leaf) => CipherText::EmptyMap(leaf.to_bytes()),
        CipherText::Sequence(items) => CipherText::Sequence(items.iter().map(as_bytes).collect()),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), as_bytes(value)))
                .collect(),
        ),
        CipherText::Passthrough(payload) => CipherText::Passthrough(payload.clone()),
        CipherText::Term(term) => CipherText::Term(term.clone()),
        CipherText::Label(value) => CipherText::Label(value.clone()),
    }
}

fn encode<Leaf: recipher_frame::EncodeLeaf>(tree: &Node<Leaf>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_ciphertext(tree, &mut out).expect("the codec writes the tree");
    out
}

fn sealed_value() -> impl Strategy<Value = SealedValue> {
    (
        any::<[u8; 16]>(),
        any::<[u8; 16]>(),
        vec(any::<u8>(), 0..40),
        vec(any::<u8>(), 0..64),
    )
        .prop_map(|(keyset, iv, tag, ciphertext)| {
            SealedValue::from_parts(Uuid::from_bytes(keyset), iv, tag, ciphertext)
                .expect("a tag under the u16 limit")
        })
}

/// A tree of sealed values, with a passthrough of null and terms among
/// them. Map keys are unique, so the codec takes every tree.
fn sealed_tree() -> impl Strategy<Value = StackCipherText> {
    let null = PassthroughFrame(vec![recipher_frame::tags::NULL]);
    let leaf = prop_oneof![
        sealed_value().prop_map(CipherText::Single),
        sealed_value().prop_map(CipherText::EmptySequence),
        sealed_value().prop_map(CipherText::EmptyMap),
        Just(null).prop_map(CipherText::Passthrough),
        vec(any::<u8>(), 0..40).prop_map(|bytes| CipherText::Term(Term::new(bytes))),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(CipherText::Sequence),
            proptest::collection::btree_map("[a-z]{1,4}", inner, 0..4)
                .prop_map(|entries| CipherText::Map(entries.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// A tree of sealed values encodes to the bytes of the tree of their
    /// byte encodings, and the codec's length is the length written.
    #[test]
    fn a_sealed_tree_encodes_as_the_tree_of_its_leaf_bytes(tree in sealed_tree()) {
        let out = encode(&tree);
        prop_assert_eq!(&out, &encode(&as_bytes(&tree)));
        prop_assert_eq!(encoded_ciphertext_len(&tree), Ok(out.len()));
    }

    /// Read back with `SealedValue::from_bytes` as the leaf reader, the
    /// bytes give the same tree.
    #[test]
    fn a_sealed_tree_reads_back_with_from_bytes(tree in sealed_tree()) {
        let out = encode(&tree);
        let back = decode_ciphertext_with(&out, SealedValue::from_bytes)
            .expect("every leaf is in the leaf byte format");
        prop_assert_eq!(encode(&back), out);
    }
}

/// The frozen leaf the sealed-value pin uses, for one case written out.
fn one_leaf() -> SealedValue {
    SealedValue::from_parts(
        Uuid::from_bytes(*b"keyset-fixture16"),
        [7; 16],
        b"tag".to_vec(),
        vec![0xC0; 5],
    )
    .expect("a leaf")
}

#[test]
fn a_sealed_leaf_is_its_length_then_its_four_fields() {
    let mut expected = vec![0x01, 1 + 16 + 16 + 2 + 3 + 5, 0, 0, 0];
    expected.push(SealedValue::FORMAT_VERSION);
    expected.extend_from_slice(b"keyset-fixture16");
    expected.extend_from_slice(&[7; 16]);
    expected.extend_from_slice(&[3, 0]);
    expected.extend_from_slice(b"tag");
    expected.extend_from_slice(&[0xC0; 5]);
    assert_eq!(encode(&CipherText::Single(one_leaf())), expected);
}

#[test]
fn a_leaf_that_is_not_a_sealed_value_is_the_leaf_case_with_its_own_error() {
    // The second leaf has version 9. The third is truncated. Only the first
    // refusal is reported.
    let tree: Node<Vec<u8>> = CipherText::Sequence(vec![
        CipherText::Single(one_leaf().to_bytes()),
        CipherText::Single(vec![9; 40]),
        CipherText::Single(vec![SealedValue::FORMAT_VERSION]),
    ]);
    let bytes = encode(&tree);
    assert_eq!(
        decode_ciphertext_with(&bytes, SealedValue::from_bytes).err(),
        Some(DecodeError::RefusedLeaf(SealedValueError::UnknownVersion(
            9
        )))
    );

    // A fault in the tree after that leaf makes the bytes malformed.
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        decode_ciphertext_with(&trailing, SealedValue::from_bytes).err(),
        Some(DecodeError::Malformed)
    );
}

/// The codec reads and writes a term in a sequence, but decryption refuses
/// that tree: a term is an entry of a map, never an element of a sequence.
#[tokio::test]
async fn a_term_in_a_sequence_round_trips_and_decryption_refuses_it() {
    let cipher = common::stack_cipher().await;
    let label = stack_encrypt::Label::parse("documents/tags").expect("a label");
    let tree = cipher
        .default_keyset()
        .encrypt_tree(vec![String::from("a"), String::from("b")], &label)
        .await
        .expect("the list seals");
    let without = decode_ciphertext_with(&encode(&tree), SealedValue::from_bytes).expect("a copy");
    let opened: Vec<String> = cipher
        .decrypt(without, &label)
        .await
        .expect("the list opens");
    assert_eq!(opened, ["a", "b"], "without the term the list opens");
    let CipherText::Sequence(mut items) = tree else {
        panic!("a list seals as a sequence")
    };
    items.push(CipherText::Term(Term::new(vec![1, 2, 3])));
    let tree = CipherText::Sequence(items);

    let bytes = encode(&tree);
    let back = decode_ciphertext_with(&bytes, SealedValue::from_bytes).expect("the codec reads it");
    assert_eq!(encode(&back), bytes, "the tree round-trips");

    let opened: Result<Vec<String>, _> = cipher.decrypt(back, &label).await;
    assert!(
        matches!(opened, Err(stack_encrypt::Error::Aead)),
        "a term in a sequence is refused as a tree that does not open: {:?}",
        opened.as_ref().err()
    );
}
