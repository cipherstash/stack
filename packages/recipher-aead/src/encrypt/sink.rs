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
//!   [`FrameWriter`] refuses it, so a tee of the
//!   two agrees on every walk), and nothing deeper than
//!   [`MAX_DEPTH`], counted as the transport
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

use vitaminc_protected::{Buffer, Controlled, Protected};

use super::shape::{self, refuse, Locate, MapRules, Root, SeqRules, Settle, Unencryptable};
use super::EncryptError;
use crate::frame::{
    Container, Frame, FrameMap, FrameSeq, FrameWriteError, FrameWriter, PassthroughFrame, ARRAY,
    MAX_DEPTH, OBJECT, PASSTHROUGH,
};
use crate::leaf::{self, ScalarError};
use crate::plaintext::{
    Error, FixedType, Logical, MapSink, Physical, SeqSink, Sink, Step, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};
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
    /// What the sink returns when the node is in its place.
    type Ok;
    /// Put the finished node in its place.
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
    /// [`FrameWriter`].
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

/// The encrypting sink takes every shape, so it is its own checked sink.
impl<E, O: Slot> Sink for EncryptSink<E, O> {
    type Ok = O::Ok;
    type Error = EncryptError<E>;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E, O: Slot> TakesScalar for EncryptSink<E, O> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<O::Ok, Self::Error> {
        self.leaf(ty, v)
    }
}

impl<E, O: Slot> TakesNull for EncryptSink<E, O> {
    fn null(self) -> Result<O::Ok, Self::Error> {
        self.leaf(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<O::Ok, Self::Error> {
        self.null()
    }

    fn typed_null(self, ty: FixedType) -> Result<O::Ok, Self::Error> {
        self.typed_null_leaf(ty)
    }
}

impl<E, O: Slot> TakesSeq for EncryptSink<E, O> {
    type Seq = EncryptSeq<E, O>;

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
}

impl<E, O: Slot> TakesMap for EncryptSink<E, O> {
    type Map = EncryptMap<E, O>;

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
}

/// A subtree in the clear is written to a frame, in a buffer of its own.
/// When the subtree ends, the frame becomes a passthrough node.
impl<E, O: Slot> TakesPassthrough for EncryptSink<E, O> {
    type Passthrough = PassthroughSink<EncryptError<E>, O>;

    fn passthrough(self) -> Result<Self::Passthrough, Self::Error> {
        PassthroughSink::open(self.depth, self.out, EncryptError::Shape)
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

/// How a sink of a subtree in the clear makes its error from a refusal.
type Refuse<E> = fn(shape::Refusal) -> E;

/// The sink of a subtree in the clear, for the encrypting sink. It writes
/// the subtree to a frame in a buffer of its own. When the subtree ends, the
/// frame becomes a passthrough node in the slot `O`.
///
/// `E` is the error of the walk. The sink makes it from a [`Refusal`] with
/// the function it was opened with, so a sink in another crate that keeps
/// the shape rules of encryption refuses a subtree as the encrypting sink
/// does.
///
/// The buffer is wiped when it drops, as every plaintext buffer is.
pub struct PassthroughSink<E, O> {
    buffer: Buffer,
    /// The depth of the next node in the frame.
    depth: usize,
    out: O,
    refused: Refuse<E>,
}

/// Put the finished frame in the slot.
fn finish<E: Error, O: Slot>(buffer: Buffer, out: O, refused: Refuse<E>) -> Result<O::Ok, E> {
    if Frame::parse(buffer.risky_ref()).is_err() {
        return Err(shape::passthrough_error(
            FrameWriteError::Unfinished,
            &out,
            refused,
        ));
    }
    Ok(out.put(CipherText::Passthrough(PassthroughFrame(
        buffer.risky_unwrap(),
    ))))
}

impl<E: Error, O: Slot> PassthroughSink<E, O> {
    /// The sink of a subtree in the clear that starts `depth` levels below
    /// the root, at the place of `out`. The frame's root sits one level
    /// below the subtree, as the transport decoder counts it.
    ///
    /// # Errors
    ///
    /// `refused` of a [`Refusal`] at `out`, if a subtree cannot start at
    /// `depth`.
    #[doc(hidden)]
    pub fn open(depth: usize, out: O, refused: Refuse<E>) -> Result<Self, E> {
        if let Err(refusal) = shape::passthrough_starts(depth, &out) {
            return Err(refused(refusal));
        }
        Ok(Self {
            buffer: Buffer::new(),
            depth: depth + 1,
            out,
            refused,
        })
    }

    /// Write one node that is not a container, and finish.
    fn node(
        mut self,
        write: impl FnOnce(FrameWriter<'_>) -> Result<(), FrameWriteError>,
    ) -> Result<O::Ok, E> {
        match write(FrameWriter::at_depth(&mut self.buffer, self.depth)) {
            Ok(()) => finish(self.buffer, self.out, self.refused),
            Err(error) => Err(shape::passthrough_error(error, &self.out, self.refused)),
        }
    }
}

impl<E: Error, O: Slot> Sink for PassthroughSink<E, O> {
    type Ok = O::Ok;
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: Error, O: Slot> TakesScalar for PassthroughSink<E, O> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<O::Ok, Self::Error> {
        self.node(|writer| writer.scalar(ty, v))
    }
}

impl<E: Error, O: Slot> TakesNull for PassthroughSink<E, O> {
    fn null(self) -> Result<O::Ok, Self::Error> {
        self.node(|writer| writer.null())
    }

    fn omitted_null(self) -> Result<O::Ok, Self::Error> {
        self.node(|writer| writer.omitted_null())
    }

    fn typed_null(self, ty: FixedType) -> Result<O::Ok, Self::Error> {
        self.node(|writer| writer.typed_null(ty))
    }
}

impl<E: Error, O: Slot> TakesSeq for PassthroughSink<E, O> {
    type Seq = PassthroughContainer<E, O>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Self::Error> {
        match Container::open(self.buffer, ARRAY, self.depth, len) {
            Ok(container) => Ok(PassthroughContainer {
                container,
                out: self.out,
                refused: self.refused,
            }),
            Err(error) => Err(shape::passthrough_error(error, &self.out, self.refused)),
        }
    }
}

impl<E: Error, O: Slot> TakesMap for PassthroughSink<E, O> {
    type Map = PassthroughContainer<E, O>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, Self::Error> {
        match Container::open(self.buffer, OBJECT, self.depth, len) {
            Ok(container) => Ok(PassthroughContainer {
                container,
                out: self.out,
                refused: self.refused,
            }),
            Err(error) => Err(shape::passthrough_error(error, &self.out, self.refused)),
        }
    }
}

/// A subtree in the clear inside a subtree in the clear is written after
/// its tag, one level deeper, into the same buffer.
impl<E: Error, O: Slot> TakesPassthrough for PassthroughSink<E, O> {
    type Passthrough = Self;

    fn passthrough(mut self) -> Result<Self, Self::Error> {
        if self.depth > MAX_DEPTH {
            return Err(shape::passthrough_error(
                FrameWriteError::TooDeep,
                &self.out,
                self.refused,
            ));
        }
        self.buffer.push(PASSTHROUGH);
        self.depth += 1;
        Ok(self)
    }
}

/// The elements or the entries of a [`PassthroughSink`].
pub struct PassthroughContainer<E, O> {
    container: Container<Buffer, FrameWriteError>,
    out: O,
    refused: Refuse<E>,
}

impl<E: Error, O: Slot> SeqSink for PassthroughContainer<E, O> {
    type Ok = O::Ok;
    type Error = E;
    type Element<'s>
        = PassthroughWriter<'s, E>
    where
        Self: 's;

    fn element(&mut self) -> Result<PassthroughWriter<'_, E>, Self::Error> {
        let at: &dyn Locate = &self.out;
        match self.container.element() {
            Ok(writer) => Ok(PassthroughWriter::new(writer, at, self.refused)),
            Err(error) => Err(shape::passthrough_error(error, at, self.refused)),
        }
    }

    fn end(self) -> Result<O::Ok, Self::Error> {
        match self.container.end() {
            Ok(buffer) => finish(buffer, self.out, self.refused),
            Err(error) => Err(shape::passthrough_error(error, &self.out, self.refused)),
        }
    }
}

impl<E: Error, O: Slot> MapSink for PassthroughContainer<E, O> {
    type Ok = O::Ok;
    type Error = E;
    type Entry<'s>
        = PassthroughWriter<'s, E>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<PassthroughWriter<'_, E>, Self::Error> {
        let at: &dyn Locate = &self.out;
        match self.container.entry(key) {
            Ok(writer) => Ok(PassthroughWriter::new(writer, at, self.refused)),
            Err(error) => Err(shape::passthrough_error(error, at, self.refused)),
        }
    }

    fn end(self) -> Result<O::Ok, Self::Error> {
        match self.container.end() {
            Ok(buffer) => finish(buffer, self.out, self.refused),
            Err(error) => Err(shape::passthrough_error(error, &self.out, self.refused)),
        }
    }
}

/// A frame writer inside a subtree in the clear. It writes as a
/// [`FrameWriter`] does, and reports an error as the encrypting sink does:
/// at the place where the subtree starts.
pub struct PassthroughWriter<'s, E> {
    writer: FrameWriter<'s>,
    at: &'s dyn Locate,
    refused: Refuse<E>,
}

impl<'s, E> PassthroughWriter<'s, E> {
    fn new(writer: FrameWriter<'s>, at: &'s dyn Locate, refused: Refuse<E>) -> Self {
        Self {
            writer,
            at,
            refused,
        }
    }
}

impl<E: Error> Sink for PassthroughWriter<'_, E> {
    type Ok = ();
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: Error> TakesScalar for PassthroughWriter<'_, E> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<(), Self::Error> {
        self.writer
            .scalar(ty, v)
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }
}

impl<E: Error> TakesNull for PassthroughWriter<'_, E> {
    fn null(self) -> Result<(), Self::Error> {
        self.writer
            .null()
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }

    fn omitted_null(self) -> Result<(), Self::Error> {
        self.writer
            .omitted_null()
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }

    fn typed_null(self, ty: FixedType) -> Result<(), Self::Error> {
        self.writer
            .typed_null(ty)
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }
}

impl<'s, E: Error> TakesSeq for PassthroughWriter<'s, E> {
    type Seq = PassthroughSeq<'s, E>;

    fn seq(self, len: Option<usize>) -> Result<PassthroughSeq<'s, E>, Self::Error> {
        match self.writer.seq(len) {
            Ok(seq) => Ok(PassthroughSeq {
                seq,
                at: self.at,
                refused: self.refused,
            }),
            Err(error) => Err(shape::passthrough_error(error, self.at, self.refused)),
        }
    }
}

impl<'s, E: Error> TakesMap for PassthroughWriter<'s, E> {
    type Map = PassthroughMap<'s, E>;

    fn map(self, len: Option<usize>) -> Result<PassthroughMap<'s, E>, Self::Error> {
        match self.writer.map(len) {
            Ok(map) => Ok(PassthroughMap {
                map,
                at: self.at,
                refused: self.refused,
            }),
            Err(error) => Err(shape::passthrough_error(error, self.at, self.refused)),
        }
    }
}

impl<'s, E: Error> TakesPassthrough for PassthroughWriter<'s, E> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, Self::Error> {
        match self.writer.passthrough() {
            Ok(writer) => Ok(PassthroughWriter::new(writer, self.at, self.refused)),
            Err(error) => Err(shape::passthrough_error(error, self.at, self.refused)),
        }
    }
}

/// The elements of a sequence inside a subtree in the clear.
pub struct PassthroughSeq<'s, E> {
    seq: FrameSeq<'s>,
    at: &'s dyn Locate,
    refused: Refuse<E>,
}

impl<E: Error> SeqSink for PassthroughSeq<'_, E> {
    type Ok = ();
    type Error = E;
    type Element<'e>
        = PassthroughWriter<'e, E>
    where
        Self: 'e;

    fn element(&mut self) -> Result<PassthroughWriter<'_, E>, Self::Error> {
        match self.seq.element() {
            Ok(writer) => Ok(PassthroughWriter::new(writer, self.at, self.refused)),
            Err(error) => Err(shape::passthrough_error(error, self.at, self.refused)),
        }
    }

    fn end(self) -> Result<(), Self::Error> {
        self.seq
            .end()
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }
}

/// The entries of a map inside a subtree in the clear.
pub struct PassthroughMap<'s, E> {
    map: FrameMap<'s>,
    at: &'s dyn Locate,
    refused: Refuse<E>,
}

impl<E: Error> MapSink for PassthroughMap<'_, E> {
    type Ok = ();
    type Error = E;
    type Entry<'e>
        = PassthroughWriter<'e, E>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<PassthroughWriter<'_, E>, Self::Error> {
        match self.map.entry(key) {
            Ok(writer) => Ok(PassthroughWriter::new(writer, self.at, self.refused)),
            Err(error) => Err(shape::passthrough_error(error, self.at, self.refused)),
        }
    }

    fn end(self) -> Result<(), Self::Error> {
        self.map
            .end()
            .map_err(|error| shape::passthrough_error(error, self.at, self.refused))
    }
}

#[cfg(test)]
mod tests;
