//! Encryption as a sink.
//!
//! [`EncryptSink`] turns each scalar into tagged leaf plaintext and owns
//! every container rule in one place:
//!
//! - an empty sequence or map is an empty marker, which is sealed and so
//!   authenticated like any other leaf;
//! - a passthrough subtree is framed, in the clear;
//! - the value keeps the [`shape`] rules: no duplicate keys,
//!   at least one leaf sealed in every container with children, no child
//!   sink dropped without a value (as
//!   [`FrameWriter`](crate::frame::FrameWriter) refuses it, so a tee of the
//!   two agrees on every walk), and nothing deeper than
//!   [`MAX_DEPTH`](crate::frame::MAX_DEPTH), counted as the transport
//!   decoder counts it, so every ciphertext planned here can be read back.
//!
//! A refusal is a [`Refusal`]: the rule, and the
//! [`Path`](crate::plaintext::Path) to the node that broke it. Each child
//! sink holds only a borrow of its parent's place and its own index or
//! key, so the path is built only when a value is refused.
//!
//! The sink holds no context and never calls a cipher. It stages the value
//! as a tree of [`Plaintext`] leaves, and [`Node::seal`] seals them
//! afterwards. Sealing derives each leaf's AAD from its place in the tree:
//!
//! - a sequence element under [`Context::for_sequence_element`];
//! - a map value under [`Context::for_map_entry`] of its key;
//! - an empty marker under [`Context::for_empty_sequence`] or
//!   [`Context::for_empty_map`].
//!
//! So the walk is synchronous, wherever the keys come from. Terms that a
//! sink teed with this one collects are complete before any leaf is
//! sealed.

use core::marker::PhantomData;

use vitaminc_protected::{Controlled, Protected};

use super::shape::{self, refuse, Locate, MapRules, Root, SeqRules, Settle, Unencryptable};
use super::EncryptError;
use crate::frame::PassthroughFrame;
use crate::leaf::{self, ScalarError};
use crate::plaintext::{EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink, Step};
use crate::seal::{Node, Plaintext};
use crate::CipherText;

// Names that the docs in this file link to.
#[cfg(doc)]
use super::shape::Refusal;
#[cfg(doc)]
use crate::Context;

/// Where a finished node goes: back to the caller, or into a parent. It
/// also knows where the node sits, for a refusal.
pub trait Slot: Locate {
    type Ok;
    fn put(self, node: Node<Plaintext>) -> Self::Ok;
}

impl Slot for Root {
    type Ok = Node<Plaintext>;
    fn put(self, node: Node<Plaintext>) -> Node<Plaintext> {
        node
    }
}

/// Tell a container's rules how its child ended.
fn settle(settle: Settle<'_>, node: &Node<Plaintext>) {
    if matches!(node, CipherText::Passthrough(_)) {
        settle.passthrough();
    } else {
        settle.sealed();
    }
}

/// An element slot in a parent sequence: the parent's items, this
/// element's hold on the parent's rules, and the parent's place.
pub struct Push<'s> {
    items: &'s mut Vec<Node<Plaintext>>,
    settle: Settle<'s>,
    parent: &'s dyn Locate,
}

impl Locate for Push<'_> {
    fn locate(&self, steps: &mut Vec<Step>) {
        self.settle.locate_under(self.parent, steps);
    }
}

impl Slot for Push<'_> {
    type Ok = ();
    fn put(self, node: Node<Plaintext>) {
        settle(self.settle, &node);
        self.items.push(node);
    }
}

/// An entry slot in a parent map: the parent's entries, this entry's hold
/// on the parent's rules, which also lends it the key, and the parent's
/// place.
pub struct Entry<'s> {
    entries: &'s mut Vec<(String, Node<Plaintext>)>,
    settle: Settle<'s>,
    parent: &'s dyn Locate,
}

impl Locate for Entry<'_> {
    fn locate(&self, steps: &mut Vec<Step>) {
        self.settle.locate_under(self.parent, steps);
    }
}

impl Slot for Entry<'_> {
    type Ok = ();
    /// The key stays in the parent's rules until the map ends, and the
    /// entry holds an empty string in its place, which does not allocate.
    fn put(self, node: Node<Plaintext>) {
        settle(self.settle, &node);
        self.entries.push((String::new(), node));
    }
}

/// The encrypting sink.
///
/// `E` is the cipher's error type, so this sink can be teed with others
/// before any cipher is involved; the sink itself never produces
/// `EncryptError::Cipher`.
pub struct EncryptSink<E, O = Root> {
    out: O,
    /// How far below the root this node sits.
    depth: usize,
    _error: PhantomData<E>,
}

impl<E> EncryptSink<E, Root> {
    /// A sink for a whole value. Its `Ok` is the staged value.
    /// [`Node::seal`] seals it under a context.
    pub fn new() -> Self {
        Self {
            out: Root,
            depth: 0,
            _error: PhantomData,
        }
    }
}

impl<E> Default for EncryptSink<E, Root> {
    fn default() -> Self {
        Self::new()
    }
}

/// A place that a caller lends for the staged value. A refusal's path
/// starts at that value.
impl Locate for &mut Option<Node<Plaintext>> {
    fn locate(&self, _: &mut Vec<Step>) {}
}

impl Slot for &mut Option<Node<Plaintext>> {
    type Ok = ();
    fn put(self, node: Node<Plaintext>) {
        *self = Some(node);
    }
}

impl<'s, E> EncryptSink<E, &'s mut Option<Node<Plaintext>>> {
    /// A sink for a whole value. The staged value is written to `place`
    /// when the walk ends, and the sink's `Ok` is `()`.
    ///
    /// Use it to tee this sink with a sink that also writes to a place
    /// the caller lends, such as a
    /// [`FrameWriter`](crate::frame::FrameWriter).
    pub fn into(place: &'s mut Option<Node<Plaintext>>) -> Self {
        Self {
            out: place,
            depth: 0,
            _error: PhantomData,
        }
    }
}

impl<E, O: Slot> EncryptSink<E, O> {
    /// Plan one scalar as one leaf: its tag, then its payload.
    fn leaf(self, ty: Option<Logical>, v: Physical<'_>) -> Result<O::Ok, EncryptError<E>> {
        shape::scalar(self.depth, ty, &v, &self.out)?;
        // Sized once, so the buffer never regrows and leaves a copy behind.
        let mut plaintext = Protected::new(Vec::with_capacity(leaf::max_len(&v)));
        leaf::write_leaf(ty, v, plaintext.risky_inner_mut()).map_err(|e| {
            refuse(
                &self.out,
                match e {
                    ScalarError::Invalid => Unencryptable::InvalidValue,
                    ScalarError::TooLong | ScalarError::Malformed => Unencryptable::Unwritable,
                },
            )
        })?;
        Ok(self.out.put(CipherText::Single(plaintext)))
    }

    /// Plan an absent value of a fixed-width type as one leaf: a typed
    /// null, as long as a leaf holding a value of the type. A timestamp's
    /// null is a nanosecond timestamp's, as its value is sealed in
    /// nanoseconds ([`leaf::sealed_null_type`]).
    fn typed_null_leaf(self, ty: FixedType) -> Result<O::Ok, EncryptError<E>> {
        shape::scalar(self.depth, None, &Physical::Null, &self.out)?;
        let ty = leaf::sealed_null_type(ty);
        let mut plaintext = Protected::new(Vec::with_capacity(leaf::typed_null_len(ty)));
        leaf::write_typed_null(ty, plaintext.risky_inner_mut());
        Ok(self.out.put(CipherText::Single(plaintext)))
    }
}

/// An empty container's marker: an empty plaintext, sealed like a leaf.
fn marker() -> Plaintext {
    Protected::new(Vec::new())
}

impl<E, O: Slot> Sink for EncryptSink<E, O> {
    type Ok = O::Ok;
    type Error = EncryptError<E>;
    type Seq = EncryptSeq<E, O>;
    type Map = EncryptMap<E, O>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<O::Ok, Self::Error> {
        self.leaf(ty, v)
    }

    fn typed_null(self, ty: FixedType) -> Result<O::Ok, Self::Error> {
        self.typed_null_leaf(ty)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Self::Error> {
        shape::container(self.depth, &self.out)?;
        Ok(EncryptSeq {
            items: Vec::with_capacity(len.unwrap_or(0).min(1024)),
            rules: SeqRules::new(),
            out: self.out,
            depth: self.depth,
            _error: PhantomData,
        })
    }

    fn map(self, _len: Option<usize>) -> Result<Self::Map, Self::Error> {
        shape::container(self.depth, &self.out)?;
        Ok(EncryptMap {
            entries: Vec::new(),
            rules: MapRules::new(),
            out: self.out,
            depth: self.depth,
            _error: PhantomData,
        })
    }

    /// Passthrough is non-sensitive by design: it is framed, not sealed.
    /// The frame's buffer becomes the `PassthroughFrame` as it is, rather
    /// than being copied out and the original wiped.
    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<O::Ok, Self::Error> {
        let frame =
            shape::frame_passthrough(value.lend(), self.depth, &self.out, EncryptError::Shape)?;
        Ok(self.out.put(CipherText::Passthrough(PassthroughFrame(
            frame.risky_unwrap(),
        ))))
    }
}

pub struct EncryptSeq<E, O> {
    items: Vec<Node<Plaintext>>,
    rules: SeqRules,
    out: O,
    depth: usize,
    _error: PhantomData<E>,
}

impl<E, O: Slot> SeqSink for EncryptSeq<E, O> {
    type Ok = O::Ok;
    type Error = EncryptError<E>;
    type Element<'s>
        = EncryptSink<E, Push<'s>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, Self::Error> {
        Ok(EncryptSink {
            out: Push {
                settle: self.rules.element(&self.out)?,
                items: &mut self.items,
                parent: &self.out,
            },
            depth: self.depth + 1,
            _error: PhantomData,
        })
    }

    fn end(self) -> Result<O::Ok, Self::Error> {
        self.rules.end(&self.out)?;
        let node = if self.items.is_empty() {
            CipherText::EmptySequence(marker())
        } else {
            CipherText::Sequence(self.items)
        };
        Ok(self.out.put(node))
    }
}

pub struct EncryptMap<E, O> {
    /// Each entry's node, in order, with an empty key until the map ends.
    entries: Vec<(String, Node<Plaintext>)>,
    /// The only copy of each key, which `end` moves into `entries`.
    rules: MapRules,
    out: O,
    depth: usize,
    _error: PhantomData<E>,
}

impl<E, O: Slot> MapSink for EncryptMap<E, O> {
    type Ok = O::Ok;
    type Error = EncryptError<E>;
    type Entry<'s>
        = EncryptSink<E, Entry<'s>>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Self::Error> {
        Ok(EncryptSink {
            out: Entry {
                settle: self.rules.entry(key, &self.out)?,
                entries: &mut self.entries,
                parent: &self.out,
            },
            depth: self.depth + 1,
            _error: PhantomData,
        })
    }

    fn end(mut self) -> Result<O::Ok, Self::Error> {
        self.rules.end(&self.out)?;
        for (key, at) in self.rules.into_keys() {
            if let Some((slot, _)) = self.entries.get_mut(at) {
                *slot = key;
            }
        }
        let node = if self.entries.is_empty() {
            CipherText::EmptyMap(marker())
        } else {
            CipherText::Map(self.entries)
        };
        Ok(self.out.put(node))
    }
}

#[cfg(test)]
mod tests;
