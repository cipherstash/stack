//! Consuming readers over native encryption output.
//!
//! A destination that stores encrypted output in its own shape (an EQL
//! envelope, say) implements [`Transcode`] with a [`Visitor`]; the cipher's
//! native output is a [`Reader`] that drives it. Reading moves the existing
//! leaves, markers, and terms into the destination as they are: nothing is
//! serialised, re-encrypted, or gathered into an intermediate tree first.
//!
//! What a reader hands over is what the cipher produced, no more: a sealed
//! leaf or marker is authenticated ciphertext, but passthrough metadata and
//! terms are not, and a visitor must not present them as such.
//!
//! Every item here is public in [`sealed`](crate::sealed).

use crate::index::{EqualityTerm, MatchConfig, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use crate::{CipherText, Error, PassthroughFrame, SealedValue, StackCipherText, Term};

/// An encrypted output that can drive a destination visitor.
///
/// Implemented by the native [`StackCipherText`] tree and by every term
/// type; [`Encryption::transcode`](crate::target::Encryption::transcode) calls it on
/// an operation's completed output.
pub trait Reader: Sized {
    /// Hand this output to `visitor`, consuming it.
    ///
    /// # Errors
    ///
    /// Whatever the visitor returns; for its default methods, that is
    /// [`Error::UnsupportedShape`].
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error>;
    /// Build this output into `T`, with the visitor that `T` names.
    ///
    /// `output.transcode::<T>()` is `output.read(T::visitor())`. The caller
    /// names the type, not its visitor.
    ///
    /// # Errors
    ///
    /// Whatever the visitor of `T` returns. A shape that it does not take
    /// is refused with [`Error::UnsupportedShape`].
    fn transcode<T: Transcode>(self) -> Result<T, Error> {
        self.read(T::visitor())
    }
}
/// How a destination is built from each shape of encrypted output.
///
/// Every method has a default that refuses with [`Error::UnsupportedShape`],
/// so a destination implements only the shapes it stores: a scalar column
/// takes `sealed` and nothing else, and is then refused a sequence rather
/// than handed one flattened. Markers arrive sealed: none of these methods
/// authenticates what it is given.
pub trait Visitor: Sized {
    /// The destination this visitor builds.
    type Value;
    /// One sealed leaf: a scalar's ciphertext. An absent optional is one
    /// too, a sealed null, so opening it under the wrong context fails
    /// like any leaf.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn sealed(self, _: SealedValue) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A non-empty sequence, read one item at a time.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn sequence<R: SequenceReader>(self, _: R) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A non-empty map, read one entry at a time.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn map<R: MapReader>(self, _: R) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// The sealed marker of an empty sequence.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn empty_sequence(self, _: SealedValue) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// The sealed marker of an empty map.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn empty_map(self, _: SealedValue) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// Passthrough metadata the plaintext carried alongside its encrypted
    /// fields, as the frame of its subtree. Not authenticated: the reader
    /// hands it over as it was given.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn passthrough(self, _: PassthroughFrame) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A term node of the tree: a search term's bytes, under a map key
    /// that says which term it is. One-way, and not authenticated. Only the
    /// tree's reader calls this; a typed term calls the method of its own
    /// type below.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn term(self, _: Term) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A label node of the tree: the frame of a label's value, under a map
    /// key that says which label it is. A label is a part of a context
    /// that is safe to show. It is not sealed: the reader hands it over as
    /// it was given.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn label(self, _: PassthroughFrame) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// An equality term. One-way, and not authenticated.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn equality(self, _: EqualityTerm) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A match term. One-way, and not authenticated.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn matching<O: MatchConfig>(self, _: MatchTerms<O>) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// An order-revealing term. One-way, and not authenticated.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn ore<T: crate::Orderable>(self, _: OreTerm<T>) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// An order-preserving term. One-way, and not authenticated.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn ope<T: crate::Orderable>(self, _: OpeTerm<T>) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
    /// A block ORE term. One-way, and not authenticated.
    ///
    /// # Errors
    ///
    /// Refuses with [`Error::UnsupportedShape`] unless overridden.
    fn ore_block<T: crate::Orderable>(self, _: OreBlockTerm<T>) -> Result<Self::Value, Error> {
        Err(Error::UnsupportedShape)
    }
}
/// A destination that names its visitor. So any [`Reader`] is built into it
/// by type alone, with [`Reader::transcode`]. Choosing the visitor sees
/// neither plaintext nor cipher.
pub trait Transcode: Sized {
    /// The visitor that builds this destination.
    type Visitor: Visitor<Value = Self>;
    /// A fresh visitor for one output.
    fn visitor() -> Self::Visitor;
}
/// Streaming access to an existing sequence. Each item is itself a
/// [`Reader`], so nesting is read the same way; the child owns its output.
pub trait SequenceReader {
    /// One item of the sequence.
    type Item: Reader;
    /// The next item, in the sequence's order.
    fn next(&mut self) -> Option<Self::Item>;
    /// How many items remain — a capacity hint, not a promise.
    fn remaining(&self) -> usize;
}
/// Streaming access to an existing map.
///
/// Keys keep their original spelling and order, and a destination must store
/// them exactly: Vitamin C derives each entry's authenticated context from
/// its key, so a renamed key fails to open.
pub trait MapReader {
    /// One entry's value.
    type Item: Reader;
    /// The next entry, in the map's order.
    fn next(&mut self) -> Option<(String, Self::Item)>;
    /// How many entries remain — a capacity hint, not a promise.
    fn remaining(&self) -> usize;
}
impl SequenceReader for std::vec::IntoIter<StackCipherText> {
    type Item = StackCipherText;
    fn next(&mut self) -> Option<Self::Item> {
        Iterator::next(self)
    }
    fn remaining(&self) -> usize {
        self.len()
    }
}
impl MapReader for std::vec::IntoIter<(String, StackCipherText)> {
    type Item = StackCipherText;
    fn next(&mut self) -> Option<(String, Self::Item)> {
        Iterator::next(self)
    }
    fn remaining(&self) -> usize {
        self.len()
    }
}
impl Reader for StackCipherText {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            CipherText::Single(leaf) => visitor.sealed(leaf),
            CipherText::Sequence(items) => visitor.sequence(items.into_iter()),
            CipherText::Map(entries) => visitor.map(entries.into_iter()),
            CipherText::EmptySequence(marker) => visitor.empty_sequence(marker),
            CipherText::EmptyMap(marker) => visitor.empty_map(marker),
            CipherText::Passthrough(value) => visitor.passthrough(value),
            CipherText::Term(term) => visitor.term(term),
            CipherText::Label(value) => visitor.label(value),
        }
    }
}
/// Builds a [`StackCipherText`] from the nodes that a reader gives it, as
/// they are.
///
/// [`StackCipherText::visitor`](Transcode::visitor) returns it. So
/// [`Reader::transcode`] builds the tree from any reader by type alone. A
/// value stored in a shape of its own, such as an EQL value, gives back
/// the tree that its declaration decrypts.
///
/// Each kind of node becomes the variant of its kind. A sequence and a map
/// are read one item at a time. A visitor of this kind builds each item. A
/// map keeps its keys and their order. Reading a `StackCipherText` with
/// this visitor gives an equal tree.
///
/// A typed term is refused with [`Error::UnsupportedShape`]. That is an
/// equality, match, ORE, OPE, or block ORE term. A reader of the tree
/// gives a term as a term node.
pub struct StackCipherTextVisitor;

impl Visitor for StackCipherTextVisitor {
    type Value = StackCipherText;

    fn sealed(self, leaf: SealedValue) -> Result<StackCipherText, Error> {
        Ok(CipherText::Single(leaf))
    }

    fn sequence<R: SequenceReader>(self, mut items: R) -> Result<StackCipherText, Error> {
        std::iter::from_fn(|| items.next())
            .map(|item| item.read(Self))
            .collect::<Result<_, _>>()
            .map(CipherText::Sequence)
    }

    fn map<R: MapReader>(self, mut entries: R) -> Result<StackCipherText, Error> {
        std::iter::from_fn(|| entries.next())
            .map(|(key, node)| node.read(Self).map(|node| (key, node)))
            .collect::<Result<_, _>>()
            .map(CipherText::Map)
    }

    fn empty_sequence(self, marker: SealedValue) -> Result<StackCipherText, Error> {
        Ok(CipherText::EmptySequence(marker))
    }

    fn empty_map(self, marker: SealedValue) -> Result<StackCipherText, Error> {
        Ok(CipherText::EmptyMap(marker))
    }

    fn passthrough(self, frame: PassthroughFrame) -> Result<StackCipherText, Error> {
        Ok(CipherText::Passthrough(frame))
    }

    fn term(self, term: Term) -> Result<StackCipherText, Error> {
        Ok(CipherText::Term(term))
    }

    fn label(self, frame: PassthroughFrame) -> Result<StackCipherText, Error> {
        Ok(CipherText::Label(frame))
    }
}

/// A [`StackCipherText`] is built from any reader by a
/// [`StackCipherTextVisitor`]. So `stored.transcode::<StackCipherText>()`
/// gives back the tree of a value stored in a shape of its own. A
/// declaration decrypts that tree.
impl Transcode for StackCipherText {
    type Visitor = StackCipherTextVisitor;

    fn visitor() -> StackCipherTextVisitor {
        StackCipherTextVisitor
    }
}
impl Reader for EqualityTerm {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.equality(self)
    }
}
impl<O: MatchConfig> Reader for MatchTerms<O> {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.matching(self)
    }
}
impl<T: crate::Orderable> Reader for OreTerm<T> {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.ore(self)
    }
}
impl<T: crate::Orderable> Reader for OpeTerm<T> {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.ope(self)
    }
}
impl<T: crate::Orderable> Reader for OreBlockTerm<T> {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.ore_block(self)
    }
}
