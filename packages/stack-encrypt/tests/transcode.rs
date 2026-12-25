//! A consumer outside the crate: typed EQL-shaped records, native readers, and
//! cross-opening through the canonical cipher path. No plaintext Serde fallback.
mod common;
use recipher_aead::plaintext::AnySink;
use stack_encrypt::context::{AcceptsContext, AeadContext, NoCallerContext, RequiredContext};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::sealed::{MapReader, Reader, SequenceReader, Transcode, Visitor};
use stack_encrypt::target::{self, Borrowed, DecryptSource, EncryptTarget};
use stack_encrypt::{
    nonempty, CipherText, ContextPiece, DecryptField, DecryptFrom, Decryptable, Decryption,
    Encrypt, EncryptInto, EncryptNull, Encryption, Error, IntoContext, MaybeEmpty, NonEmpty,
    PassthroughFrame, SealedValue, StackCipherText, Term,
};
use std::sync::atomic::Ordering;
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq)]
struct Identifier {
    table: String,
    column: String,
}
impl Identifier {
    fn email() -> NonEmpty<Self> {
        NonEmpty::new(Self {
            table: "users".into(),
            column: "email".into(),
        })
        .unwrap()
    }
}
impl MaybeEmpty for Identifier {
    fn is_empty(&self) -> bool {
        self.table.is_empty() || self.column.is_empty()
    }
}
impl<'a> IntoContext<'a> for Identifier {
    fn into_context(self) -> ContextPiece<'a> {
        (self.table, self.column).into_context()
    }
}

struct StoredLeaf(Vec<u8>);
struct LeafVisitor;
impl Visitor for LeafVisitor {
    type Value = StoredLeaf;
    fn sealed(self, leaf: SealedValue) -> Result<StoredLeaf, Error> {
        Ok(StoredLeaf(leaf.to_bytes()))
    }
}
impl Transcode for StoredLeaf {
    type Visitor = LeafVisitor;
    fn visitor() -> LeafVisitor {
        LeafVisitor
    }
}
// A ciphertext alone: it seals, and derives no term, so it requires the AEAD
// context, as the canonical `StackCipherText` does.
impl<S: Encrypt + stack_encrypt::EncryptRef + Zeroize> EncryptTarget<S> for StoredLeaf {
    type ContextInput = RequiredContext<AeadContext>;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        target::ciphertext().transcode().accepting()
    }
}
impl<P: stack_encrypt::Decrypt + Zeroize + Send + 'static> DecryptSource<P> for StoredLeaf {
    type ContextInput = RequiredContext<AeadContext>;
    fn decryption<K: 'static>(self, context: Self::ContextInput) -> Decryption<P, K> {
        match SealedValue::from_bytes(&self.0) {
            Ok(leaf) => target::open(CipherText::Single(leaf), context.into_inner()),
            Err(error) => Decryption::failed(Error::Other(Box::new(error))),
        }
    }
}
// What makes the leaf a field of a derived record: it says that it holds
// ciphertext, and it opens under the context the record hands its fields.
impl Decryptable for StoredLeaf {
    const DECRYPTABLE: bool = true;
}
impl<P: Zeroize + 'static, Ctx> DecryptField<P, Ctx> for StoredLeaf
where
    Self: DecryptSource<P>,
    Ctx: Into<<Self as DecryptSource<P>>::ContextInput>,
{
    fn decryption_field<K: 'static>(self, ctx: Ctx) -> Option<Decryption<P, K>> {
        Some(self.decryption(ctx.into()))
    }
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
struct TextEq {
    #[stash(context_field)]
    i: Identifier,
    c: StoredLeaf,
    hm: EqualityTerm,
    #[stash(default = 3)]
    v: u8,
}

fn other_column() -> NonEmpty<Identifier> {
    NonEmpty::new(Identifier {
        table: "users".into(),
        column: "other".into(),
    })
    .unwrap()
}

#[tokio::test]
async fn stored_identifier_supplies_every_operations_context() {
    let (cipher, generates, _) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let email = "alice@example.com".to_owned();
    let record: TextEq = email
        .clone()
        .encrypt_into_with_context(&keyset, Identifier::email())
        .await
        .unwrap();
    assert_eq!(
        record.i,
        Identifier::email().into_inner(),
        "the identifier is stored in the record as given"
    );
    assert_eq!(record.v, 3, "a defaulted field is filled, not derived");
    assert_eq!(
        generates.load(Ordering::SeqCst),
        1,
        "one ciphertext leaf means one data key, in one batch"
    );
    let probe: EqualityTerm = email
        .clone()
        .encrypt_into_with_context(&keyset, Identifier::email())
        .await
        .unwrap();
    assert_eq!(
        record.hm, probe,
        "the term is derived under the stored identifier, so a probe under it matches"
    );
    // Storage envelope names c/hm add no extra AAD; the canonical path opens it.
    let opened: String = cipher
        .decrypt(
            CipherText::Single(SealedValue::from_bytes(&record.c.0).unwrap()),
            Identifier::email(),
        )
        .await
        .unwrap();
    assert_eq!(
        opened, email,
        "the canonical path opens a leaf the record sealed under the identifier alone"
    );
}

#[tokio::test]
async fn canonical_ciphertext_opens_through_the_record() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let email = "alice@example.com".to_owned();
    let canonical = keyset
        .encrypt_tree(email.clone(), Identifier::email())
        .await
        .unwrap();
    let probe: EqualityTerm = email
        .clone()
        .encrypt_into_with_context(&keyset, Identifier::email())
        .await
        .unwrap();
    let record = TextEq {
        i: Identifier::email().into_inner(),
        c: canonical.read(LeafVisitor).unwrap(),
        hm: probe,
        v: 3,
    };
    let opened: String = String::decrypt_from(record, &cipher).await.unwrap();
    assert_eq!(
        opened, email,
        "a record assembled from canonical output opens under its stored identifier"
    );
}

#[tokio::test]
async fn expected_identifier_is_checked_before_any_key_is_retrieved() {
    let (cipher, _, retrieves) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let email = "alice@example.com".to_owned();
    let record: TextEq = email
        .clone()
        .encrypt_into_with_context(&keyset, Identifier::email())
        .await
        .unwrap();
    let before = retrieves.load(Ordering::SeqCst);
    let result = String::decrypt_from_with_context(record, &cipher, other_column()).await;
    assert!(
        matches!(result, Err(Error::ContextMismatch { .. })),
        "a stored identifier that differs from the expected one is a mismatch, got {result:?}"
    );
    assert_eq!(
        retrieves.load(Ordering::SeqCst),
        before,
        "the mismatch is refused before ZeroKMS is asked for a key"
    );
}

#[tokio::test]
async fn empty_stored_identifier_is_refused_before_any_key_is_retrieved() {
    let (cipher, _, retrieves) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let email = "alice@example.com".to_owned();
    let mut record: TextEq = email
        .clone()
        .encrypt_into_with_context(&keyset, Identifier::email())
        .await
        .unwrap();
    record.i.column.clear();
    let before = retrieves.load(Ordering::SeqCst);
    let result = String::decrypt_from(record, &cipher).await;
    assert!(
        result.is_err(),
        "a stored identifier is data, not a proof: an empty one fails validation"
    );
    assert_eq!(
        retrieves.load(Ordering::SeqCst),
        before,
        "validation runs before ZeroKMS is asked for a key"
    );
}

#[derive(Clone)]
struct WithoutSerde(String);
impl Zeroize for WithoutSerde {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl Encrypt for WithoutSerde {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit(sink)
    }
}

impl EncryptNull for WithoutSerde {}
impl Encrypt for &WithoutSerde {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self.0).visit(sink)
    }
}
#[tokio::test]
async fn ciphertext_uses_plaintexts_native_contract_without_serde() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let result: StoredLeaf = WithoutSerde("native".into())
        .encrypt_into_with_context(&keyset, nonempty!("value"))
        .await
        .unwrap();
    let opened: String = cipher
        .decrypt(
            CipherText::Single(SealedValue::from_bytes(&result.0).unwrap()),
            nonempty!("value"),
        )
        .await
        .unwrap();
    assert_eq!(
        opened, "native",
        "a plaintext without Serde seals through its own Plaintext impl and opens canonically"
    );
    let text = String::from("borrowed");
    // A `&str` is not `Zeroize`, so it is not the source of a target. The
    // operation the target is built on still seals one, run directly.
    let result: StoredLeaf = keyset
        .run(
            target::ciphertext::<&str, _, Borrowed>().transcode(),
            &text.as_str(),
            AeadContext::from(nonempty!("value")),
        )
        .await
        .unwrap();
    let opened: String = cipher
        .decrypt(
            CipherText::Single(SealedValue::from_bytes(&result.0).unwrap()),
            nonempty!("value"),
        )
        .await
        .unwrap();
    assert_eq!(opened, text, "a borrowed plaintext seals the same way");
}

#[tokio::test]
async fn scalar_destination_refuses_a_sequence() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    // A scalar destination must refuse a sequence rather than flatten or serialize it.
    let result = vec![1u32, 2]
        .encrypt_into_with_context::<StoredLeaf, _>(&keyset, nonempty!("value"))
        .await;
    assert!(
        matches!(result, Err(Error::UnsupportedShape)),
        "a visitor that only takes `sealed` refuses a sequence by type, got {:?}",
        result.err()
    );
}

// A target whose declaration carries every context it needs asks its caller
// for none: `ContextInput = NoCallerContext`.
struct FixedLeaf(StoredLeaf);
impl<S: Encrypt + stack_encrypt::EncryptRef + Zeroize> EncryptTarget<S> for FixedLeaf {
    type ContextInput = NoCallerContext;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        // The declaration names its own context with `under`; no caller
        // context then satisfies the `DeclaredContext` that leaves.
        target::ciphertext()
            .transcode()
            .map(Self)
            .under(nonempty!("fixed/leaf"))
            .accepting()
    }
}
impl<P: stack_encrypt::Decrypt + Zeroize + Send + 'static> DecryptSource<P> for FixedLeaf {
    type ContextInput = NoCallerContext;
    fn decryption<K: 'static>(self, _: NoCallerContext) -> Decryption<P, K> {
        self.0
            .decryption(RequiredContext::supplied(nonempty!("fixed/leaf").into()))
    }
}

#[tokio::test]
async fn a_target_that_takes_no_caller_context_supplies_its_own() {
    let cipher = common::stack_cipher().await;
    let keyset = cipher.default_keyset();
    let text = String::from("fixed");
    let stored: FixedLeaf = text.clone().encrypt_into(&keyset).await.unwrap();
    let opened: String = cipher
        .decrypt(
            CipherText::Single(SealedValue::from_bytes(&stored.0 .0).unwrap()),
            nonempty!("fixed/leaf"),
        )
        .await
        .unwrap();
    assert_eq!(
        opened, text,
        "the leaf was sealed under the context the declaration named, not one the caller gave"
    );
    let stored: FixedLeaf = text.clone().encrypt_into(&keyset).await.unwrap();
    let opened: String = String::decrypt_from(stored, &cipher).await.unwrap();
    assert_eq!(
        opened, text,
        "and it opens back through the declaration alone"
    );
}

// An illustrative final storage format. Each native child is consumed directly
// into its destination; no intermediate universal tree or byte buffer is built.
enum Stored {
    Value(SealedValue),
    List(Vec<Stored>),
    Object(Vec<(String, Stored)>),
    EmptyList(SealedValue),
    EmptyObject(SealedValue),
    Metadata(PassthroughFrame),
    Term(Vec<u8>),
}
struct TreeVisitor;
impl Visitor for TreeVisitor {
    type Value = Stored;
    fn sealed(self, leaf: SealedValue) -> Result<Stored, Error> {
        Ok(Stored::Value(leaf))
    }
    fn sequence<R: SequenceReader>(self, mut reader: R) -> Result<Stored, Error> {
        let mut output = Vec::with_capacity(reader.remaining());
        while let Some(child) = reader.next() {
            output.push(child.read(TreeVisitor)?);
        }
        Ok(Stored::List(output))
    }
    fn map<R: MapReader>(self, mut reader: R) -> Result<Stored, Error> {
        let mut output = Vec::with_capacity(reader.remaining());
        while let Some((key, child)) = reader.next() {
            output.push((key, child.read(TreeVisitor)?));
        }
        Ok(Stored::Object(output))
    }
    fn empty_sequence(self, marker: SealedValue) -> Result<Stored, Error> {
        Ok(Stored::EmptyList(marker))
    }
    fn empty_map(self, marker: SealedValue) -> Result<Stored, Error> {
        Ok(Stored::EmptyObject(marker))
    }
    fn passthrough(self, value: PassthroughFrame) -> Result<Stored, Error> {
        Ok(Stored::Metadata(value))
    }
    fn term(self, term: Term) -> Result<Stored, Error> {
        Ok(Stored::Term(term.into_bytes()))
    }
}
impl Stored {
    fn native(self) -> StackCipherText {
        match self {
            Self::Value(v) => CipherText::Single(v),
            Self::List(v) => CipherText::Sequence(v.into_iter().map(Self::native).collect()),
            Self::Object(v) => {
                CipherText::Map(v.into_iter().map(|(k, v)| (k, v.native())).collect())
            }
            Self::EmptyList(v) => CipherText::EmptySequence(v),
            Self::EmptyObject(v) => CipherText::EmptyMap(v),
            Self::Metadata(v) => CipherText::Passthrough(v),
            Self::Term(v) => CipherText::Term(Term::new(v)),
        }
    }
}

#[test]
fn native_readers_report_the_number_of_remaining_entries() {
    struct LengthVisitor;

    impl Visitor for LengthVisitor {
        type Value = usize;

        fn sequence<R: SequenceReader>(self, mut reader: R) -> Result<usize, Error> {
            let length = reader.remaining();
            assert_eq!(
                length, 3,
                "sequence should initially report all three entries"
            );
            for consumed in 1..=length {
                assert!(
                    reader.next().is_some(),
                    "sequence entry {consumed} should exist"
                );
                assert_eq!(
                    reader.remaining(),
                    length - consumed,
                    "sequence should report its remaining length after entry {consumed}"
                );
            }
            assert!(
                reader.next().is_none(),
                "sequence should end after three entries"
            );
            Ok(length)
        }

        fn map<R: MapReader>(self, mut reader: R) -> Result<usize, Error> {
            let length = reader.remaining();
            assert_eq!(length, 3, "map should initially report all three entries");
            for consumed in 1..=length {
                assert!(reader.next().is_some(), "map entry {consumed} should exist");
                assert_eq!(
                    reader.remaining(),
                    length - consumed,
                    "map should report its remaining length after entry {consumed}"
                );
            }
            assert!(
                reader.next().is_none(),
                "map should end after three entries"
            );
            Ok(length)
        }
    }

    let value = || CipherText::Passthrough(common::passthrough(7_u32));
    let sequence: StackCipherText = CipherText::Sequence(vec![value(), value(), value()]);
    assert_eq!(
        sequence.read(LengthVisitor).unwrap(),
        3,
        "sequence should yield three entries"
    );

    let map: StackCipherText = CipherText::Map(vec![
        ("first".into(), value()),
        ("second".into(), value()),
        ("third".into(), value()),
    ]);
    assert_eq!(
        map.read(LengthVisitor).unwrap(),
        3,
        "map should yield three entries"
    );
}

#[tokio::test]
async fn native_readers_preserve_map_keys_and_authenticated_markers() {
    use std::collections::HashMap;
    let (cipher, generates, retrieves) = common::counting_cipher().await;
    let keyset = cipher.default_keyset();
    let value: HashMap<String, Vec<Option<String>>> = HashMap::from([
        ("entries".into(), vec![Some("secret".into()), None]),
        ("empty".into(), vec![]),
    ]);
    let tree = keyset
        .encrypt_tree(value.clone(), nonempty!("document"))
        .await
        .unwrap();
    let stored = tree.read(TreeVisitor).unwrap();
    let opened: HashMap<String, Vec<Option<String>>> = cipher
        .decrypt(stored.native(), nonempty!("document"))
        .await
        .unwrap();
    assert_eq!(
        opened, value,
        "a tree read into a destination and back opens as the original value"
    );
    assert_eq!(
        generates.load(Ordering::SeqCst),
        1,
        "the whole document sealed under one data key"
    );
    assert_eq!(
        retrieves.load(Ordering::SeqCst),
        1,
        "and opened with one retrieval"
    );
    // Transcoding keeps the authentication: changing a cryptographic map key fails.
    let tree = keyset
        .encrypt_tree(value, nonempty!("document"))
        .await
        .unwrap();
    let Stored::Object(mut entries) = tree.read(TreeVisitor).unwrap() else {
        panic!("object")
    };
    entries[0].0 = "renamed".into();
    let opened: Result<HashMap<String, Vec<Option<String>>>, _> = cipher
        .decrypt(Stored::Object(entries).native(), nonempty!("document"))
        .await;
    assert!(
        opened.is_err(),
        "a map key is part of its entry's authenticated context: renaming it fails to open"
    );
    let tree = keyset
        .encrypt_tree(HashMap::<String, String>::new(), nonempty!("document"))
        .await
        .unwrap();
    let Stored::EmptyObject(marker) = tree.read(TreeVisitor).unwrap() else {
        panic!("empty map marker")
    };
    // A marker is sealed data, not an unauthenticated empty container.
    let opened: Result<HashMap<String, String>, _> = cipher
        .decrypt(CipherText::EmptyMap(marker), nonempty!("wrong"))
        .await;
    assert!(
        opened.is_err(),
        "an empty-map marker is sealed under its context, not an unauthenticated empty container"
    );
    let stored = CipherText::Passthrough(common::passthrough(17u32))
        .read(TreeVisitor)
        .unwrap();
    let Stored::Metadata(value) = stored else {
        panic!("metadata")
    };
    assert_eq!(
        common::passthrough_u32(&value),
        17,
        "passthrough metadata reaches the destination as it was given"
    );
    let stored = CipherText::Term(Term::new(vec![1, 2, 3]))
        .read(TreeVisitor)
        .unwrap();
    let Stored::Term(bytes) = stored else {
        panic!("a term")
    };
    assert_eq!(
        bytes,
        [1, 2, 3],
        "a term's bytes reach the destination as they were given"
    );
}

/// A visitor that takes a label is given the frame of the label's value.
#[test]
fn a_label_reaches_a_visitor_that_takes_one() {
    struct Labels;
    impl Visitor for Labels {
        type Value = Vec<u8>;
        fn label(self, value: PassthroughFrame) -> Result<Vec<u8>, Error> {
            Ok(value.0)
        }
    }
    let frame = CipherText::Label(PassthroughFrame(vec![0x00]))
        .read(Labels)
        .unwrap();
    assert_eq!(
        frame,
        [0x00],
        "a label's frame reaches the visitor as given"
    );
}

/// A visitor that does not take a label refuses one.
#[test]
fn a_label_is_refused_by_a_visitor_that_does_not_take_one() {
    struct Nothing;
    impl Visitor for Nothing {
        type Value = ();
    }
    let result = CipherText::Label(PassthroughFrame(vec![0x00])).read(Nothing);
    assert!(
        matches!(result, Err(Error::UnsupportedShape)),
        "the default refuses a label"
    );
}

/// A visitor that does not take a term refuses one.
#[test]
fn a_term_is_refused_by_a_visitor_that_does_not_take_one() {
    struct Nothing;
    impl Visitor for Nothing {
        type Value = ();
    }
    let result = CipherText::Term(Term::new(vec![1])).read(Nothing);
    assert!(
        matches!(result, Err(Error::UnsupportedShape)),
        "the default refuses a term"
    );
}

/// A reader is built into a type that names its visitor, as `read` builds it.
#[test]
fn a_reader_transcodes_into_a_type_that_names_its_visitor() {
    #[derive(Debug, PartialEq)]
    struct LabelFrame(Vec<u8>);
    struct LabelFrameVisitor;
    impl Visitor for LabelFrameVisitor {
        type Value = LabelFrame;
        fn label(self, value: PassthroughFrame) -> Result<LabelFrame, Error> {
            Ok(LabelFrame(value.0))
        }
    }
    impl Transcode for LabelFrame {
        type Visitor = LabelFrameVisitor;
        fn visitor() -> LabelFrameVisitor {
            LabelFrameVisitor
        }
    }
    let label = || CipherText::Label(PassthroughFrame(vec![0x01, 0x02]));
    let transcoded: LabelFrame = label().transcode().unwrap();
    assert_eq!(
        transcoded,
        LabelFrame(vec![0x01, 0x02]),
        "the visitor that the type names builds it from the label's frame"
    );
    assert_eq!(
        transcoded,
        label().read(LabelFrame::visitor()).unwrap(),
        "transcode builds what read builds with the same visitor"
    );
}

/// A plain copy of a tree: each node with its bytes. A `CipherText` has
/// no `PartialEq`, and the `Debug` of a term or a frame hides its bytes.
#[derive(Clone, Debug, PartialEq)]
enum Shape {
    Single(Vec<u8>),
    Sequence(Vec<Shape>),
    Map(Vec<(String, Shape)>),
    EmptySequence(Vec<u8>),
    EmptyMap(Vec<u8>),
    Passthrough(Vec<u8>),
    Term(Vec<u8>),
    Label(Vec<u8>),
}

impl Shape {
    /// The shape of `tree`.
    fn of(tree: &StackCipherText) -> Self {
        match tree {
            CipherText::Single(leaf) => Self::Single(leaf.to_bytes()),
            CipherText::Sequence(items) => Self::Sequence(items.iter().map(Self::of).collect()),
            CipherText::Map(entries) => Self::Map(
                entries
                    .iter()
                    .map(|(key, node)| (key.clone(), Self::of(node)))
                    .collect(),
            ),
            CipherText::EmptySequence(marker) => Self::EmptySequence(marker.to_bytes()),
            CipherText::EmptyMap(marker) => Self::EmptyMap(marker.to_bytes()),
            CipherText::Passthrough(frame) => Self::Passthrough(frame.0.clone()),
            CipherText::Term(term) => Self::Term(term.as_bytes().to_vec()),
            CipherText::Label(frame) => Self::Label(frame.0.clone()),
        }
    }

    /// The tree of this shape. Each leaf and each marker is decoded from
    /// its bytes.
    fn into_tree(self) -> StackCipherText {
        let sealed = |bytes: Vec<u8>| SealedValue::from_bytes(&bytes).expect("a sealed value");
        match self {
            Self::Single(bytes) => CipherText::Single(sealed(bytes)),
            Self::Sequence(items) => {
                CipherText::Sequence(items.into_iter().map(Self::into_tree).collect())
            }
            Self::Map(entries) => CipherText::Map(
                entries
                    .into_iter()
                    .map(|(key, node)| (key, node.into_tree()))
                    .collect(),
            ),
            Self::EmptySequence(bytes) => CipherText::EmptySequence(sealed(bytes)),
            Self::EmptyMap(bytes) => CipherText::EmptyMap(sealed(bytes)),
            Self::Passthrough(bytes) => CipherText::Passthrough(PassthroughFrame(bytes)),
            Self::Term(bytes) => CipherText::Term(Term::new(bytes)),
            Self::Label(bytes) => CipherText::Label(PassthroughFrame(bytes)),
        }
    }
}

/// The bytes of a sealed value, from a real encryption.
fn sealed_bytes() -> Vec<u8> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let cipher = common::stack_cipher().await;
        match cipher
            .default_keyset()
            .encrypt_tree("leaf".to_owned(), nonempty!("value"))
            .await
            .expect("the value should be sealed")
        {
            CipherText::Single(leaf) => leaf.to_bytes(),
            other => panic!("a scalar should be sealed as one leaf, got: {other:?}"),
        }
    })
}

/// `tree`, read by the visitor of a `StackCipherText`, as a shape.
fn rebuilt(tree: StackCipherText) -> Shape {
    let rebuilt: StackCipherText = tree.transcode().expect("the visitor should build a tree");
    Shape::of(&rebuilt)
}

mod given_a_tree_read_by_the_visitor_of_a_stack_ciphertext {
    use super::*;

    #[test]
    fn builds_a_sealed_value() {
        let shape = Shape::Single(sealed_bytes());

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_sequence_with_each_item() {
        let shape = Shape::Sequence(vec![
            Shape::Single(sealed_bytes()),
            Shape::Passthrough(vec![1]),
        ]);

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_map_with_each_key_in_order() {
        let shape = Shape::Map(vec![
            ("c".to_owned(), Shape::Single(sealed_bytes())),
            ("path".to_owned(), Shape::Label(vec![2])),
            ("eq".to_owned(), Shape::Term(vec![3])),
        ]);

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_the_marker_of_an_empty_sequence() {
        let shape = Shape::EmptySequence(sealed_bytes());

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_the_marker_of_an_empty_map() {
        let shape = Shape::EmptyMap(sealed_bytes());

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_passthrough() {
        let shape = Shape::Passthrough(vec![4, 5]);

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_term() {
        let shape = Shape::Term(vec![6, 7]);

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_label() {
        let shape = Shape::Label(vec![8, 9]);

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn builds_a_map_with_no_entries() {
        let shape = Shape::Map(Vec::new());

        assert_eq!(rebuilt(shape.clone().into_tree()), shape);
    }

    #[test]
    fn refuses_a_typed_term() {
        let built = EqualityTerm::from_bytes([7; 32]).transcode::<StackCipherText>();

        assert!(
            matches!(built, Err(Error::UnsupportedShape)),
            "a typed term should be refused, got: {built:?}"
        );
    }

    mod given_any_tree {
        use proptest::prelude::*;

        use super::*;

        /// Any shape of a tree, with `leaf` as the bytes of each sealed
        /// value and marker.
        fn shapes(leaf: Vec<u8>) -> impl Strategy<Value = Shape> {
            let bytes = || proptest::collection::vec(any::<u8>(), 0..8);
            prop_oneof![
                Just(Shape::Single(leaf.clone())),
                Just(Shape::EmptySequence(leaf.clone())),
                Just(Shape::EmptyMap(leaf)),
                bytes().prop_map(Shape::Passthrough),
                bytes().prop_map(Shape::Term),
                bytes().prop_map(Shape::Label),
            ]
            .prop_recursive(3, 32, 4, |inner| {
                let key = any::<u8>().prop_map(|key| format!("k{key}"));
                prop_oneof![
                    proptest::collection::vec(inner.clone(), 0..4).prop_map(Shape::Sequence),
                    proptest::collection::vec((key, inner), 0..4).prop_map(Shape::Map),
                ]
            })
        }

        proptest! {
            #[test]
            fn builds_an_equal_tree(shape in shapes(sealed_bytes())) {
                prop_assert_eq!(rebuilt(shape.clone().into_tree()), shape);
            }
        }
    }
}
