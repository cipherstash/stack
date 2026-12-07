use vitaminc_protected::{OpaqueDebug, TimingSafeEq};

/// The ciphertext tree [`encrypt`](fn@crate::encrypt) produces and
/// [`decrypt`](fn@crate::decrypt) consumes.
///
/// The shape mirrors the structure of the plaintext that was encrypted: a
/// scalar yields [`Single`](CipherText::Single), while non-empty sequences
/// and maps yield [`Sequence`](CipherText::Sequence) and
/// [`Map`](CipherText::Map). Empty composites use the authenticated marker
/// variants [`EmptySequence`](CipherText::EmptySequence) and
/// [`EmptyMap`](CipherText::EmptyMap), since they contain no element
/// ciphertexts to authenticate the supplied AAD. Nested structures are
/// represented recursively. An absent value (`Option::None`, a host null)
/// is a null leaf, a `Single` like any other scalar: the plain null, or a
/// typed null padded to its type's length (see
/// [`tags::TYPED_NULL`](crate::leaf::tags::TYPED_NULL)).
///
/// The two parameters:
///
/// - `Leaf` is the sealed leaf the cipher produces
///   ([`Cipher::Leaf`](crate::Cipher::Leaf)) — e.g. [`LocalCipherText`](crate::LocalCipherText)
///   for a local AES cipher, or an envelope leaf that additionally carries
///   a wrapped data key.
/// - `P` is the passthrough payload. For the sink-based path it is a
///   [`PassthroughFrame`](crate::PassthroughFrame): [`Node`](crate::Node)
///   is this tree with that payload.
///
/// Only the `Leaf` type carries a byte-level format commitment (and should
/// implement `serde` where ciphertexts are persisted). The container itself
/// has no canonical byte representation: hosts project it onto their native
/// structures (a JS object tree, the Go binding's transport codec), with
/// leaves as opaque byte strings.
///
/// A [`Term`](CipherText::Term) holds a search term that an index derived
/// from a value, stored beside the value's ciphertext. Nothing in this
/// crate writes one: a caller that derives terms puts each in a map, under
/// a key that says which term it is.
///
/// A [`Label`](CipherText::Label) is a part of a context that stays with
/// the output, such as a field path or a row ID. Nothing in this crate
/// writes one or reads its value: a caller puts each in a map, under a key
/// that says which label it is.
#[derive(Debug)]
pub enum CipherText<Leaf, P> {
    /// A single sealed value.
    Single(Leaf),
    /// A sequence of ciphertexts produced from a sequence-shaped plaintext.
    Sequence(Vec<CipherText<Leaf, P>>),
    /// An empty sequence, authenticated under domain-separated AAD
    /// ([`Context::for_empty_sequence`](crate::Context::for_empty_sequence))
    /// by a marker leaf.
    EmptySequence(Leaf),
    /// A map of (cleartext key, ciphertext value) pairs produced from a
    /// map-shaped plaintext. Keys are stored in the clear but are bound into
    /// each value's AAD via [`Context::for_map_entry`](crate::Context::for_map_entry),
    /// so they cannot be swapped or renamed undetected (passthrough entries
    /// excepted).
    Map(Vec<(String, CipherText<Leaf, P>)>),
    /// An empty map, authenticated under domain-separated AAD
    /// ([`Context::for_empty_map`](crate::Context::for_empty_map)) by a
    /// marker leaf.
    EmptyMap(Leaf),
    /// A subtree passed through the container **unencrypted and
    /// unauthenticated**. Non-sensitive data only — see
    /// [`Sink::passthrough`](crate::Sink::passthrough).
    Passthrough(P),
    /// A search term: bytes an index derived from a value. It is not
    /// encrypted and not authenticated, and it is not a sealed leaf, so it
    /// does not count as the sealed content of the container it is in.
    ///
    /// A term is an entry of a map. Opening and walking a tree skip it,
    /// and refuse one at the root or as an element of a sequence.
    Term(Term),
    /// A label: a part of a context that is safe to show, kept beside
    /// what it is bound to. It contains the frame of the label's value. It
    /// is not encrypted, and it is not a sealed leaf, so it does not count
    /// as the sealed content of the container it is in.
    ///
    /// A label is an entry of a map. Opening and walking a tree skip it,
    /// and refuse one at the root or as an element of a sequence.
    Label(P),
}

/// The bytes of a search term, such as an equality term.
///
/// The bytes do not say what kind of term they are: the map key above the
/// [`CipherText::Term`] node says that. A term is derived from a value but
/// is not the value, and it is kept in the clear beside the value's
/// ciphertext. Its `Debug` output does not show the bytes.
#[derive(Clone, OpaqueDebug, TimingSafeEq)]
pub struct Term(Vec<u8>);

impl Term {
    /// A term made of these bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The term's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The term's bytes, owned.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for Term {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
