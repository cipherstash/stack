/// A value as a tree. One shape for every stage of a value: staged for
/// encryption, sealed, and opened. The leaf type says which stage it is.
///
/// The shape mirrors the structure of the value: a scalar is a
/// [`Single`](Node::Single), while non-empty sequences and maps are a
/// [`Sequence`](Node::Sequence) and a [`Map`](Node::Map). Empty composites
/// use the marker variants [`EmptySequence`](Node::EmptySequence) and
/// [`EmptyMap`](Node::EmptyMap), whose leaf authenticates the supplied AAD,
/// since they have no element to authenticate it. Nested structures are
/// represented recursively. An absent value (`Option::None`, a host null)
/// is a null leaf, a `Single` like any other scalar: the plain null, or a
/// typed null padded to its type's length (see
/// [`tags::TYPED_NULL`](crate::tags::TYPED_NULL)).
///
/// The two parameters:
///
/// - `Leaf` is what a leaf holds. For a sealed value it is the leaf the
///   cipher produces ([`Cipher::Leaf`](crate::Cipher::Leaf)): a
///   [`LocalCipherText`](crate::LocalCipherText) for a local AES cipher, or
///   an envelope leaf that also carries a wrapped data key. For a value
///   staged for encryption, or opened, it is plaintext.
/// - `P` is the passthrough payload: a
///   [`PassthroughFrame`](crate::PassthroughFrame) unless it is named.
///
/// Only the `Leaf` type carries a byte-level format commitment (and should
/// implement `serde` where ciphertexts are persisted). The tree itself
/// has no canonical byte representation: hosts project it onto their native
/// structures (a JS object tree, the Go binding's transport codec), with
/// leaves as opaque byte strings.
#[derive(Debug)]
pub enum Node<Leaf, P = crate::frame::PassthroughFrame> {
    /// A single sealed value.
    Single(Leaf),
    /// A sequence of ciphertexts produced from a sequence-shaped plaintext.
    Sequence(Vec<Node<Leaf, P>>),
    /// An empty sequence, authenticated under domain-separated AAD
    /// ([`Context::for_empty_sequence`](crate::Context::for_empty_sequence))
    /// by a marker leaf.
    EmptySequence(Leaf),
    /// A map of (cleartext key, ciphertext value) pairs produced from a
    /// map-shaped plaintext. Keys are stored in the clear but are bound into
    /// each value's AAD via [`Context::for_map_entry`](crate::Context::for_map_entry),
    /// so they cannot be swapped or renamed undetected (passthrough entries
    /// excepted).
    Map(Vec<(String, Node<Leaf, P>)>),
    /// An empty map, authenticated under domain-separated AAD
    /// ([`Context::for_empty_map`](crate::Context::for_empty_map)) by a
    /// marker leaf.
    EmptyMap(Leaf),
    /// A subtree passed through the container **unencrypted and
    /// unauthenticated**. Non-sensitive data only — see
    /// [`Sink::passthrough`](crate::Sink::passthrough).
    Passthrough(P),
}

/// The tree's earlier name. A tree is a ciphertext only when its leaves are
/// sealed, so the name is [`Node`]. This alias stays for code that still
/// says `CipherText`.
pub type CipherText<Leaf, P> = Node<Leaf, P>;
