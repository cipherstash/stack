//! The transport bytes of a ciphertext, one node at a time.
//!
//! [`encode_ciphertext`](super::encode_ciphertext) and
//! [`decode_ciphertext_with`](super::decode_ciphertext_with) write and read a
//! whole [`CipherText`](recipher_aead::CipherText) tree. This module writes
//! and reads the same bytes with no such tree:
//!
//! - [`write_nodes`] gives a [`NodeWriter`] for each node. A visitor writes
//!   each part of an output as it is given the part.
//! - [`TransportNode::parse`] checks all the bytes first, and then gives each
//!   node as a borrowed value.
//!
//! Both have the limits and the rules of the whole-tree codec.

use std::collections::HashSet;
use std::marker::PhantomData;

use recipher_aead::Frame;
use vitaminc_protected::{Buffer, OpaqueDebug};

use super::{
    one_frame, write_leaf, CodecError, EncodeLeaf, Reader, CT_EMPTY_MAP, CT_EMPTY_SEQ, CT_LABEL,
    CT_MAP, CT_PASSTHROUGH, CT_SEQ, CT_SINGLE, CT_TERM, MAX_DEPTH,
};

/// Writes one ciphertext as transport bytes, one node at a time.
///
/// `write` is given the [`NodeWriter`] of the root. It returns the
/// [`WrittenNode`] that the writer gives for the root. So `write` cannot
/// return with no node written, or with two.
///
/// The bytes are those that [`encode_ciphertext`](super::encode_ciphertext)
/// writes for the same nodes. Each one decodes: the writer refuses what the
/// decoder refuses.
///
/// A passthrough can be plaintext. So the bytes are in a [`Buffer`]. The
/// buffer is wiped when it is dropped, and leaves no copy when it grows.
///
/// # Errors
///
/// The error of `write`. A [`NodeWriter`] gives a [`CodecError`] for a node
/// that the decoder would refuse. Nothing is returned then.
///
/// # Examples
///
/// ```
/// use recipher_frame::{write_nodes, CodecError, TransportNode};
/// use vitaminc_protected::Controlled as _;
///
/// let bytes = write_nodes(|root| {
///     let mut outputs = root.map()?;
///     outputs.entry("c", |node| node.leaf(&[0xAB; 16]))?;
///     outputs.entry("eq", |node| node.term(&[7; 32]))?;
///     outputs.end()
/// })?;
///
/// match TransportNode::parse(bytes.risky_ref())? {
///     TransportNode::Map(outputs) => assert_eq!(outputs[1].0, "eq"),
///     other => panic!("expected a map, got: {other:?}"),
/// }
/// # Ok::<(), CodecError>(())
/// ```
pub fn write_nodes<E>(
    write: impl for<'n> FnOnce(NodeWriter<'n>) -> Result<WrittenNode<'n>, E>,
) -> Result<Buffer, E> {
    let mut out = Buffer::new();
    write(NodeWriter {
        out: &mut out,
        depth: 0,
    })
    .map(drop)?;
    Ok(out)
}

/// The proof that one node was written. Only the [`NodeWriter`] of that node
/// gives it, and its lifetime is the lifetime of that writer. So the proof of
/// one node cannot stand for another.
#[derive(Debug)]
#[must_use = "return it from the function that was given the writer of the node"]
pub struct WrittenNode<'n>(PhantomData<&'n mut ()>);

/// Writes one node. Each method takes the writer, so it writes one node and
/// no more.
///
/// A node that is nested deeper than [`MAX_DEPTH`] is refused, by every
/// method.
#[derive(OpaqueDebug)]
pub struct NodeWriter<'n> {
    out: &'n mut Buffer,
    /// How many containers the node is in.
    #[non_sensitive]
    depth: usize,
}

impl<'n> NodeWriter<'n> {
    /// Writes a sealed leaf.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the leaf writes another number of bytes than its
    /// [`leaf_len`](EncodeLeaf::leaf_len), or when the node is too deep.
    pub fn leaf<LEAF>(mut self, leaf: &LEAF) -> Result<WrittenNode<'n>, CodecError>
    where
        LEAF: EncodeLeaf + ?Sized,
    {
        let mut with_its_length = Vec::new();
        write_leaf(&mut with_its_length, leaf)?;
        self.start(CT_SINGLE)?;
        self.out.extend_from_slice(&with_its_length);
        Ok(WrittenNode(PhantomData))
    }

    /// Writes a term: the bytes that an index derived.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the node is too deep, or when the bytes do not fit
    /// a `u32` length.
    pub fn term(mut self, bytes: &[u8]) -> Result<WrittenNode<'n>, CodecError> {
        self.start(CT_TERM)?;
        self.bytes(bytes)?;
        Ok(WrittenNode(PhantomData))
    }

    /// Writes a label: the frame of its value.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the node is too deep, or when `value` is too deep
    /// where the node is.
    pub fn label(self, value: Frame<'_>) -> Result<WrittenNode<'n>, CodecError> {
        self.frame(CT_LABEL, value)
    }

    /// Writes a value in the clear, as its frame.
    ///
    /// # Errors
    ///
    /// As for [`label`](Self::label).
    pub fn passthrough(self, value: Frame<'_>) -> Result<WrittenNode<'n>, CodecError> {
        self.frame(CT_PASSTHROUGH, value)
    }

    /// Starts a sequence.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the node is too deep.
    pub fn sequence(self) -> Result<SequenceWriter<'n>, CodecError> {
        Children::start(self, CT_SEQ).map(SequenceWriter)
    }

    /// Starts a map.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the node is too deep.
    pub fn map(self) -> Result<MapWriter<'n>, CodecError> {
        Children::start(self, CT_MAP).map(|children| MapWriter {
            children,
            keys: HashSet::new(),
        })
    }

    /// Writes the kind of the node, unless the node is too deep.
    fn start(&mut self, kind: u8) -> Result<(), CodecError> {
        if self.depth > MAX_DEPTH {
            return Err(CodecError);
        }
        self.out.push(kind);
        Ok(())
    }

    /// Writes the length of `bytes`, and then `bytes`.
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        self.out.extend_from_slice(&length(bytes.len())?);
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes a node of `kind` with a frame in it. The frame is one level
    /// deeper than the node, as the decoder reads it.
    fn frame(mut self, kind: u8, value: Frame<'_>) -> Result<WrittenNode<'n>, CodecError> {
        one_frame(value.as_bytes(), self.depth + 1)?;
        self.start(kind)?;
        self.bytes(value.as_bytes())?;
        Ok(WrittenNode(PhantomData))
    }
}

/// A length or a count, as the codec writes it.
fn length(len: usize) -> Result<[u8; 4], CodecError> {
    u32::try_from(len)
        .map(u32::to_le_bytes)
        .map_err(|_| CodecError)
}

/// The children of a container. The count is before them in the bytes. It is
/// known only when the last one is written, so it is written at the end.
#[derive(OpaqueDebug)]
struct Children<'n> {
    out: &'n mut Buffer,
    /// How deep the container is.
    #[non_sensitive]
    depth: usize,
    /// Where the count is.
    #[non_sensitive]
    count_at: usize,
    #[non_sensitive]
    count: usize,
}

impl<'n> Children<'n> {
    fn start(mut node: NodeWriter<'n>, kind: u8) -> Result<Self, CodecError> {
        node.start(kind)?;
        let NodeWriter { out, depth } = node;
        let count_at = out.len();
        out.extend_from_slice(&[0; 4]);
        Ok(Self {
            out,
            depth,
            count_at,
            count: 0,
        })
    }

    /// The writer of the next child.
    fn next(&mut self) -> NodeWriter<'_> {
        self.count += 1;
        NodeWriter {
            out: self.out,
            depth: self.depth + 1,
        }
    }

    fn end(self) -> Result<WrittenNode<'n>, CodecError> {
        self.out.overwrite(self.count_at, &length(self.count)?);
        Ok(WrittenNode(PhantomData))
    }
}

/// Writes the elements of a sequence, in order.
#[derive(Debug)]
#[must_use = "a sequence is written when `end` returns"]
pub struct SequenceWriter<'n>(Children<'n>);

impl<'n> SequenceWriter<'n> {
    /// Writes the next element, with `write`.
    ///
    /// # Errors
    ///
    /// The error of `write`.
    pub fn element<E>(
        &mut self,
        write: impl for<'e> FnOnce(NodeWriter<'e>) -> Result<WrittenNode<'e>, E>,
    ) -> Result<(), E> {
        write(self.0.next()).map(drop)
    }

    /// Ends the sequence.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the number of elements does not fit a `u32`.
    pub fn end(self) -> Result<WrittenNode<'n>, CodecError> {
        self.0.end()
    }
}

/// Writes the entries of a map, in order.
#[derive(OpaqueDebug)]
#[must_use = "a map is written when `end` returns"]
pub struct MapWriter<'n> {
    #[non_sensitive]
    children: Children<'n>,
    /// The key of each entry so far.
    #[non_sensitive]
    keys: HashSet<String>,
}

impl<'n> MapWriter<'n> {
    /// Writes the next entry: `key`, and its value with `write`.
    ///
    /// # Errors
    ///
    /// - [`CodecError`] when an entry before it has the same key;
    /// - the error of `write`.
    pub fn entry<E>(
        &mut self,
        key: &str,
        write: impl for<'e> FnOnce(NodeWriter<'e>) -> Result<WrittenNode<'e>, E>,
    ) -> Result<(), E>
    where
        E: From<CodecError>,
    {
        if !self.keys.insert(key.to_owned()) {
            return Err(CodecError.into());
        }
        let mut entry = self.children.next();
        entry.bytes(key.as_bytes())?;
        write(entry).map(drop)
    }

    /// Ends the map.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the number of entries does not fit a `u32`.
    pub fn end(self) -> Result<WrittenNode<'n>, CodecError> {
        self.children.end()
    }
}

/// One node of a ciphertext in transport bytes, borrowed from the bytes.
///
/// [`parse`](Self::parse) checks every byte before it returns. So no node
/// that a caller matches on is malformed. The check is of the structure only.
/// Nothing here is authenticated: a leaf is, when it is decrypted.
///
/// `Debug` does not show the bytes of a node, because a passthrough can be
/// plaintext.
#[derive(Clone, OpaqueDebug)]
#[non_exhaustive]
pub enum TransportNode<'a> {
    /// The bytes of a sealed leaf.
    Single(&'a [u8]),
    /// The bytes of the sealed marker of an empty sequence.
    EmptySequence(&'a [u8]),
    /// The bytes of the sealed marker of an empty map.
    EmptyMap(&'a [u8]),
    /// The elements of a sequence, in order.
    Sequence(Vec<TransportNode<'a>>),
    /// The entries of a map, in order. No two have one key.
    Map(Vec<(&'a str, TransportNode<'a>)>),
    /// A value in the clear.
    Passthrough(Frame<'a>),
    /// The bytes of a term.
    Term(&'a [u8]),
    /// The value of a label.
    Label(Frame<'a>),
}

impl<'a> TransportNode<'a> {
    /// The root of the ciphertext in `bytes`.
    ///
    /// It takes the same bytes as
    /// [`decode_ciphertext`](super::decode_ciphertext), and refuses the same
    /// bytes.
    ///
    /// The time and the memory that it uses are in proportion to the number of
    /// bytes. It has no limit on the number of bytes, elements, or entries.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when `bytes` are not one ciphertext:
    ///
    /// - a node is nested deeper than [`MAX_DEPTH`];
    /// - a map has a key twice;
    /// - the kind of a node is unknown;
    /// - a length or a count is more than the bytes that follow;
    /// - bytes are left over.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let mut reader = Reader::new(bytes);
        let root = Self::read(&mut reader, 0)?;
        if reader.finished() {
            Ok(root)
        } else {
            Err(CodecError)
        }
    }

    /// Reads the next node. The node is in `depth` containers.
    ///
    /// `depth` goes up by one for each call inside another, and is checked
    /// before a byte of the node is read. So the calls nest at most
    /// [`MAX_DEPTH`] levels, and one more that refuses the node.
    ///
    /// No room is reserved from a count. Containers in containers can each
    /// state a count that the same bytes would back. So the lists grow as the
    /// nodes are read. The memory is then in proportion to the bytes.
    fn read(reader: &mut Reader<'a>, depth: usize) -> Result<Self, CodecError> {
        if depth > MAX_DEPTH {
            return Err(CodecError);
        }
        match reader.byte()? {
            CT_SINGLE => counted(reader).map(Self::Single),
            CT_EMPTY_SEQ => counted(reader).map(Self::EmptySequence),
            CT_EMPTY_MAP => counted(reader).map(Self::EmptyMap),
            CT_TERM => counted(reader).map(Self::Term),
            CT_PASSTHROUGH => one_frame(counted(reader)?, depth + 1).map(Self::Passthrough),
            CT_LABEL => one_frame(counted(reader)?, depth + 1).map(Self::Label),
            CT_SEQ => {
                let count = reader.count()?;
                let mut elements = Vec::new();
                for _ in 0..count {
                    elements.push(Self::read(reader, depth + 1)?);
                }
                Ok(Self::Sequence(elements))
            }
            CT_MAP => {
                let count = reader.count()?;
                let mut entries = Vec::new();
                let mut keys = HashSet::new();
                for _ in 0..count {
                    let key = core::str::from_utf8(counted(reader)?).map_err(|_| CodecError)?;
                    if !keys.insert(key) {
                        return Err(CodecError);
                    }
                    entries.push((key, Self::read(reader, depth + 1)?));
                }
                Ok(Self::Map(entries))
            }
            _ => Err(CodecError),
        }
    }
}

/// A length, and that many bytes.
fn counted<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], CodecError> {
    let len = reader.count()?;
    reader.take(len)
}

#[cfg(test)]
mod tests {
    use quickcheck_macros::quickcheck;
    use recipher_aead::{to_frame, CipherText, Node, PassthroughFrame, Term};
    use vitaminc_protected::Controlled as _;

    use super::super::{decode_ciphertext, encode_ciphertext, ARRAY};
    use super::*;

    /// A tree of the codec of whole trees.
    type Tree = Node<Vec<u8>>;

    /// The frame of `n` lists around a null.
    fn lists(n: usize) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..n).flat_map(|_| [ARRAY, 1, 0, 0, 0]).collect();
        bytes.push(recipher_aead::tags::NULL);
        bytes
    }

    fn frame(bytes: &[u8]) -> Frame<'_> {
        Frame::parse(bytes).expect("the bytes are a frame")
    }

    /// Writes `tree` one node at a time.
    fn write<'n>(tree: &Tree, node: NodeWriter<'n>) -> Result<WrittenNode<'n>, CodecError> {
        match tree {
            CipherText::Single(leaf) => node.leaf(leaf),
            CipherText::Term(term) => node.term(term.as_bytes()),
            CipherText::Label(value) => node.label(frame(&value.0)),
            CipherText::Passthrough(value) => node.passthrough(frame(&value.0)),
            CipherText::Sequence(elements) => {
                let mut sequence = node.sequence()?;
                for element in elements {
                    sequence.element(|node| write(element, node))?;
                }
                sequence.end()
            }
            CipherText::Map(entries) => {
                let mut map = node.map()?;
                for (key, value) in entries {
                    map.entry(key, |node| write(value, node))?;
                }
                map.end()
            }
            other => panic!("the writer has no method for: {other:?}"),
        }
    }

    fn written(tree: &Tree) -> Result<Vec<u8>, CodecError> {
        write_nodes(|root| write(tree, root)).map(|bytes| bytes.risky_ref().clone())
    }

    fn encoded(tree: &Tree) -> Result<Vec<u8>, CodecError> {
        let mut bytes = Vec::new();
        encode_ciphertext(tree, &mut bytes).map(|()| bytes)
    }

    /// The tree of the codec of whole trees, from a parsed node.
    fn tree(node: TransportNode<'_>) -> Tree {
        let owned = |value: Frame<'_>| PassthroughFrame(value.as_bytes().to_vec());
        match node {
            TransportNode::Single(bytes) => CipherText::Single(bytes.to_vec()),
            TransportNode::EmptySequence(bytes) => CipherText::EmptySequence(bytes.to_vec()),
            TransportNode::EmptyMap(bytes) => CipherText::EmptyMap(bytes.to_vec()),
            TransportNode::Term(bytes) => CipherText::Term(Term::new(bytes.to_vec())),
            TransportNode::Passthrough(value) => CipherText::Passthrough(owned(value)),
            TransportNode::Label(value) => CipherText::Label(owned(value)),
            TransportNode::Sequence(elements) => {
                CipherText::Sequence(elements.into_iter().map(tree).collect())
            }
            TransportNode::Map(entries) => CipherText::Map(
                entries
                    .into_iter()
                    .map(|(key, node)| (key.to_owned(), tree(node)))
                    .collect(),
            ),
        }
    }

    /// Every kind of node that the writer has, with containers in containers.
    fn every_kind() -> Tree {
        let value = || PassthroughFrame(lists(1));
        CipherText::Map(vec![
            ("c".into(), CipherText::Single(vec![9; 40])),
            ("tenant_id".into(), CipherText::Label(value())),
            ("eq".into(), CipherText::Term(Term::new(vec![5; 32]))),
            ("none".into(), CipherText::Sequence(Vec::new())),
            (
                "rows".into(),
                CipherText::Sequence(vec![
                    CipherText::Map(Vec::new()),
                    CipherText::Passthrough(value()),
                    CipherText::Single(Vec::new()),
                ]),
            ),
        ])
    }

    /// `n` sequences, one in another, around `inside`.
    fn in_sequences(n: usize, inside: Tree) -> Tree {
        (0..n).fold(inside, |tree, _| CipherText::Sequence(vec![tree]))
    }

    mod given_a_tree {
        use super::*;

        #[test]
        fn writes_the_bytes_of_the_codec_of_whole_trees() {
            assert_eq!(
                written(&every_kind()),
                encoded(&every_kind()),
                "each node should have the bytes that the codec writes"
            );
        }

        #[test]
        fn reads_each_node_back() {
            let mut markers = every_kind();
            if let CipherText::Map(entries) = &mut markers {
                entries.push(("s".into(), CipherText::EmptySequence(vec![1; 3])));
                entries.push(("m".into(), CipherText::EmptyMap(vec![2; 3])));
            }
            let bytes = encoded(&markers).expect("the codec writes the tree");

            let node = TransportNode::parse(&bytes).expect("the bytes are one tree");

            assert_eq!(
                encoded(&tree(node)),
                Ok(bytes.clone()),
                "each node should be the one in the bytes"
            );
        }
    }

    mod given_a_node_at_the_limit_of_the_depth {
        use super::*;

        /// Each node, and the node that is one level too deep.
        fn assert_limit(at_the_limit: Tree, too_deep: Tree) {
            let bytes = encoded(&at_the_limit);
            assert!(bytes.is_ok(), "the codec should write {at_the_limit:?}");
            assert_eq!(written(&at_the_limit), bytes, "the limit should be allowed");
            assert_eq!(encoded(&too_deep), Err(CodecError), "the codec refuses it");
            assert_eq!(written(&too_deep), Err(CodecError), "so should the writer");
        }

        #[test]
        fn refuses_one_level_more_for_each_kind() {
            let each_kind: [fn() -> Tree; 4] = [
                || CipherText::Single(vec![1]),
                || CipherText::Term(Term::new(vec![1])),
                || CipherText::Map(Vec::new()),
                || CipherText::Sequence(Vec::new()),
            ];
            for node in each_kind {
                assert_limit(
                    in_sequences(MAX_DEPTH, node()),
                    in_sequences(MAX_DEPTH + 1, node()),
                );
            }
        }

        #[test]
        fn counts_the_lists_of_a_frame_too() {
            for node in [CipherText::Label, CipherText::Passthrough] {
                let of = |n| node(PassthroughFrame(lists(n)));
                assert_limit(
                    in_sequences(2, of(MAX_DEPTH - 3)),
                    in_sequences(2, of(MAX_DEPTH - 2)),
                );
            }
        }

        #[test]
        fn counts_the_entry_of_a_map_as_one_level() {
            let in_a_map = |inside| CipherText::Map(vec![("k".into(), inside)]);
            let leaf = || CipherText::Single(vec![1]);
            assert_limit(
                in_sequences(MAX_DEPTH - 1, in_a_map(leaf())),
                in_sequences(MAX_DEPTH, in_a_map(leaf())),
            );
        }

        /// The codec does not write bytes that are too deep. So they are
        /// written here.
        #[test]
        fn is_read_and_one_level_more_is_refused() {
            let deep = |n: usize| -> Vec<u8> {
                let mut bytes: Vec<u8> = (0..n).flat_map(|_| [CT_SEQ, 1, 0, 0, 0]).collect();
                bytes.extend([CT_SINGLE, 0, 0, 0, 0]);
                bytes
            };
            let in_a_map = |n: usize| -> Vec<u8> {
                let mut bytes: Vec<u8> = (0..n)
                    .flat_map(|_| [CT_MAP, 1, 0, 0, 0, 0, 0, 0, 0])
                    .collect();
                bytes.extend([CT_TERM, 0, 0, 0, 0]);
                bytes
            };
            let in_a_frame = |kind: u8, n: usize| -> Vec<u8> {
                let value = lists(n);
                let mut bytes = vec![kind];
                bytes.extend((value.len() as u32).to_le_bytes());
                bytes.extend(value);
                bytes
            };

            for (bytes, too_deep) in [
                (deep(MAX_DEPTH), deep(MAX_DEPTH + 1)),
                (in_a_map(MAX_DEPTH), in_a_map(MAX_DEPTH + 1)),
                (
                    in_a_frame(CT_LABEL, MAX_DEPTH - 1),
                    in_a_frame(CT_LABEL, MAX_DEPTH),
                ),
                (
                    in_a_frame(CT_PASSTHROUGH, MAX_DEPTH - 1),
                    in_a_frame(CT_PASSTHROUGH, MAX_DEPTH),
                ),
            ] {
                assert!(TransportNode::parse(&bytes).is_ok(), "the limit is read");
                assert!(
                    TransportNode::parse(&too_deep).is_err(),
                    "one level more should be refused"
                );
            }
        }
    }

    mod given_a_key_twice {
        use super::*;

        #[test]
        fn refuses_the_second_entry() {
            let refused = write_nodes(|root| {
                let mut map = root.map()?;
                map.entry("k", |node| node.term(&[1]))?;
                map.entry("k", |node| node.term(&[2]))?;
                map.end()
            });

            assert_eq!(refused.err(), Some(CodecError), "a key is written once");
        }

        #[test]
        fn refuses_the_bytes() {
            let entry = [1, 0, 0, 0, b'k', CT_TERM, 0, 0, 0, 0];
            let map = |count: u8| {
                let mut bytes = vec![CT_MAP, count, 0, 0, 0];
                bytes.extend(entry.repeat(count.into()));
                bytes
            };

            assert!(TransportNode::parse(&map(1)).is_ok(), "one entry is a map");
            assert!(TransportNode::parse(&map(2)).is_err(), "a key is read once");
        }
    }

    mod given_an_error_of_the_caller {
        use super::*;

        #[derive(Debug, PartialEq)]
        struct Stop;

        impl From<CodecError> for Stop {
            fn from(_: CodecError) -> Self {
                Stop
            }
        }

        #[test]
        fn returns_it_from_an_element_and_from_an_entry() {
            let element = write_nodes(|root| {
                let mut sequence = root.sequence()?;
                sequence.element(|_| Err(Stop))?;
                Ok(sequence.end()?)
            });
            let entry = write_nodes(|root| {
                let mut map = root.map()?;
                map.entry("k", |_| Err(Stop))?;
                Ok(map.end()?)
            });

            assert_eq!(
                (element.err(), entry.err()),
                (Some(Stop), Some(Stop)),
                "the error of the caller should come back"
            );
        }
    }

    mod given_a_leaf_that_writes_another_length {
        use super::super::super::LeafWriter;
        use super::*;

        struct Short;

        impl EncodeLeaf for Short {
            fn leaf_len(&self) -> usize {
                2
            }

            fn write_leaf(&self, out: &mut LeafWriter<'_>) {
                out.write(&[1]);
            }
        }

        #[test]
        fn is_refused() {
            assert_eq!(
                write_nodes(|root| root.leaf(&Short)).err(),
                Some(CodecError),
                "a leaf should write the length that it gives"
            );
        }
    }

    mod given_bytes_that_are_not_one_tree {
        use super::*;

        #[test]
        fn refuses_every_prefix_and_a_byte_left_over() {
            let bytes = encoded(&every_kind()).expect("the codec writes the tree");

            for end in 0..bytes.len() {
                assert!(
                    TransportNode::parse(&bytes[..end]).is_err(),
                    "the first {end} bytes should be refused"
                );
            }
            let mut longer = bytes;
            longer.push(0);
            assert!(
                TransportNode::parse(&longer).is_err(),
                "a byte left over should be refused"
            );
        }

        #[test]
        fn refuses_an_unknown_kind_and_a_key_that_is_not_text() {
            for kind in [0x00, 0x02, 0x0a, 0xff] {
                assert!(
                    TransportNode::parse(&[kind, 0, 0, 0, 0]).is_err(),
                    "the kind {kind:#x} should be refused"
                );
            }
            let key = [CT_MAP, 1, 0, 0, 0, 1, 0, 0, 0, 0xff, CT_TERM, 0, 0, 0, 0];
            assert!(TransportNode::parse(&key).is_err(), "a key is UTF-8");
        }

        /// A reader that called itself for each level would overflow the
        /// stack of the thread, and abort the tests.
        #[test]
        fn refuses_a_million_levels_on_a_small_stack() {
            let levels = 1_000_000;
            let in_sequences = [CT_SEQ, 1, 0, 0, 0].repeat(levels);
            let in_maps = [CT_MAP, 1, 0, 0, 0, 0, 0, 0, 0].repeat(levels);

            let refused = std::thread::Builder::new()
                .stack_size(1024 * 1024)
                .spawn(move || {
                    [in_sequences, in_maps].map(|bytes| TransportNode::parse(&bytes).is_err())
                })
                .expect("a thread")
                .join()
                .expect("the reader should not use up the stack");

            assert_eq!(refused, [true, true], "each should be refused");
        }

        /// The two readers of the bytes are one rule in two places. So they
        /// must agree on bytes that no writer made.
        #[quickcheck]
        fn agrees_with_the_codec_of_whole_trees(at: usize, byte: u8, noise: Vec<u8>) -> bool {
            let mut bytes = encoded(&every_kind()).expect("the codec writes the tree");
            let at = at % bytes.len();
            bytes[at] = byte;
            [bytes, noise].iter().all(|bytes| {
                let whole: Result<Tree, _> = decode_ciphertext(bytes);
                let node = TransportNode::parse(bytes);
                match (whole, node) {
                    (Ok(whole), Ok(node)) => encoded(&whole) == encoded(&tree(node)),
                    (Err(_), Err(_)) => true,
                    _ => false,
                }
            })
        }
    }

    mod given_a_value_in_the_clear {
        use super::*;

        #[test]
        fn shows_none_of_it_in_debug() {
            let value = to_frame("plaintext").expect("text has a frame");
            let bytes = write_nodes(|root| {
                let mut map = root.map()?;
                map.entry("id", |node| node.passthrough(frame(value.risky_ref())))?;
                let shown = format!("{map:?}");
                assert!(
                    !shown.contains("plaintext") && !shown.contains("112, 108"),
                    "the writer should not show its bytes, got: {shown}"
                );
                map.end()
            })
            .expect("a frame is written");

            let shown = format!("{:?}", TransportNode::parse(bytes.risky_ref()));

            assert!(
                !shown.contains("plaintext") && !shown.contains("112, 108"),
                "the node should not show its bytes, got: {shown}"
            );
        }
    }
}
