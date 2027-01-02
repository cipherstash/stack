//! How each shape is read, and how the context of each enclosing
//! [`UnderContext`] reaches the encrypted values inside it.
//!
//! The example in each doc below is one output: two rows of the `users`
//! table for one tenant. It is an `UnderContext` with the path segment
//! `users` and the label `tenant_id=42`, around a `Vec` of two encrypted
//! emails. Each email has the path segment `email`. The `OutputVisitor` of
//! each email is given the label `tenant_id=42`, and the path of the two
//! segments `users` and `email`.
//!
//! A caller names none of these items. The ones that a public impl names are
//! public in this private module, so no other crate can name them.

use super::super::ciphertext::NoCiphertext;
use super::super::hlist::{HCons, HNil};
use super::super::label::LabelList;
use super::super::path::Path;
use super::super::shape::{Encrypted, Entry, IntoLeaf, Map, Passthrough, UnderContext};
use super::super::term::TermList;
use super::super::visitor::{EntryVisitor, OutputVisitor, Visitor};
use super::{MapReader, OutputsReader, Reader, SequenceReader};
use crate::Encrypt;

mod tree;

/// The context of every [`UnderContext`] that encloses the shape being read:
/// their labels and their labelled path segments.
///
/// The reader builds it on the way down from the whole output, one
/// [`NestedContext`] for each `UnderContext`. Nothing stores it. In the
/// example of the module docs, each email is read in a context of the path
/// segment `users` and the label `tenant_id=42`.
pub trait EnclosingContext: Copy {
    /// Gives `visitor` each label of the context, outermost first.
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;

    /// Returns each labelled path segment of the context, outermost first,
    /// and then the segments of `own`. In the example of the module docs,
    /// `own` is `email`. The result is `users`, then `email`.
    fn full_path(self, own: Path) -> Path;
}

/// The context of a whole output: no [`UnderContext`] encloses it.
///
/// Reading starts here. In the example of the module docs, the outer
/// `UnderContext` is read in `NoContext`. An encrypted value that the engine
/// returns on its own is read in `NoContext` too. So its visitor is given
/// only its own labels and its own path.
#[derive(Clone, Copy)]
pub struct NoContext;

impl EnclosingContext for NoContext {
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        Ok(visitor)
    }

    fn full_path(self, own: Path) -> Path {
        own
    }
}

/// The context inside one [`UnderContext`]: its own labels and path
/// segments, borrowed, and the context that encloses it.
///
/// In the example of the module docs, the `Vec` of emails is read in a
/// `NestedContext` of the path segment `users` and the label
/// `tenant_id=42`. [`NoContext`] encloses that `NestedContext`. An `UnderContext` inside
/// another adds one more `NestedContext` around the first.
pub struct NestedContext<'a, LABELS, ENCLOSING> {
    path: &'a Path,
    labels: &'a LABELS,
    enclosing: ENCLOSING,
}

impl<LABELS, ENCLOSING: Copy> Clone for NestedContext<'_, LABELS, ENCLOSING> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<LABELS, ENCLOSING: Copy> Copy for NestedContext<'_, LABELS, ENCLOSING> {}

impl<LABELS: LabelList, ENCLOSING: EnclosingContext> EnclosingContext
    for NestedContext<'_, LABELS, ENCLOSING>
{
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        self.labels
            .read_labels(self.enclosing.read_labels(visitor)?)
    }

    fn full_path(self, own: Path) -> Path {
        let mut segments = self.path.segments().to_vec();
        segments.extend(own.into_segments());
        self.enclosing.full_path(Path::from_segments(segments))
    }
}

/// A shape that can be read in the context of the `UnderContext` values
/// that enclose it.
///
/// Every shape is one. In the example of the module docs, the outer
/// `UnderContext` is read in [`NoContext`], and the `Vec` inside it is read
/// in a [`NestedContext`].
pub trait ReadInContext<LEAF> {
    /// Gives this shape to `visitor`, in `context`.
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error>;
}

/// A shape, with the context of the `UnderContext` values that enclose it.
///
/// A visitor is given one for an encrypted value, for an element of a
/// sequence, and for a field of a record. In the example of the module
/// docs, each email is given as an `InContext` of a [`NestedContext`] and
/// the email.
pub struct InContext<CONTEXT, SHAPE>(CONTEXT, SHAPE);

impl<LEAF, CONTEXT: EnclosingContext, SHAPE: ReadInContext<LEAF>> Reader<LEAF>
    for InContext<CONTEXT, SHAPE>
{
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.1.read_in_context(self.0, visitor)
    }
}

/// The visitor is given the leaf of the ciphertext, and then the context
/// and the other parts of the encrypted value.
impl<CIPHERTEXT: IntoLeaf, CONTEXT: EnclosingContext, TERMS: TermList, LABELS: LabelList>
    OutputsReader<CIPHERTEXT::Leaf> for InContext<CONTEXT, Encrypted<CIPHERTEXT, TERMS, LABELS>>
{
    fn read_outputs<VISITOR: OutputVisitor<CIPHERTEXT::Leaf>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        let InContext(context, value) = self;
        let (ciphertext, own_path, terms, labels) = value.into_parts();
        let visitor = visitor.ciphertext(ciphertext.into_leaf())?;
        let path = context.full_path(own_path);
        let visitor = if path.is_empty() {
            visitor
        } else {
            visitor.path(path)?
        };
        let visitor = context.read_labels(visitor)?;
        let visitor = labels.read_labels(visitor)?;
        terms.read_terms(visitor)
    }
}

/// An encrypted value is read with the leaf type of its ciphertext, so
/// each ciphertext type is read by a visitor of one leaf type.
impl<CIPHERTEXT: IntoLeaf, TERMS: TermList, LABELS: LabelList> ReadInContext<CIPHERTEXT::Leaf>
    for Encrypted<CIPHERTEXT, TERMS, LABELS>
{
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<CIPHERTEXT::Leaf>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.encrypted(InContext(context, self))
    }
}

/// A value with no ciphertext gives the visitor its context and its other
/// parts. [`OutputVisitor::ciphertext`] is not called.
impl<LEAF, CONTEXT, TERMS, LABELS> OutputsReader<LEAF>
    for InContext<CONTEXT, Encrypted<NoCiphertext, TERMS, LABELS>>
where
    CONTEXT: EnclosingContext,
    TERMS: TermList,
    LABELS: LabelList,
{
    fn read_outputs<VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        let InContext(context, value) = self;
        let (NoCiphertext, own_path, terms, labels) = value.into_parts();
        let path = context.full_path(own_path);
        let visitor = if path.is_empty() {
            visitor
        } else {
            visitor.path(path)?
        };
        let visitor = context.read_labels(visitor)?;
        let visitor = labels.read_labels(visitor)?;
        terms.read_terms(visitor)
    }
}

/// A value with no ciphertext is read with any leaf type. So it can be a
/// field of a record whose other fields are sealed values, and one visitor
/// reads the whole record.
///
/// `NoCiphertext` does not implement [`IntoLeaf`], so this impl and the
/// impl for a ciphertext never apply to the same type.
impl<LEAF, TERMS, LABELS> ReadInContext<LEAF> for Encrypted<NoCiphertext, TERMS, LABELS>
where
    TERMS: TermList,
    LABELS: LabelList,
{
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.encrypted(InContext(context, self))
    }
}

/// The shape inside an `UnderContext` is read in a [`NestedContext`] of its
/// labels and path segments.
impl<LEAF, LABELS: LabelList, INNER: ReadInContext<LEAF>> ReadInContext<LEAF>
    for UnderContext<LABELS, INNER>
{
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        let (path, labels, inner) = self.into_parts();
        let nested = NestedContext {
            path: &path,
            labels: &labels,
            enclosing: context,
        };
        inner.read_in_context(nested, visitor)
    }
}

/// The elements of a sequence, each with the context that encloses the
/// sequence.
///
/// In the example of the module docs, the two emails come out one at a
/// time, each as an [`InContext`] of the same [`NestedContext`].
pub struct ElementsInContext<CONTEXT, ELEMENTS>(CONTEXT, ELEMENTS);

impl<LEAF, CONTEXT: EnclosingContext, ELEMENT: ReadInContext<LEAF>> SequenceReader<LEAF>
    for ElementsInContext<CONTEXT, std::vec::IntoIter<ELEMENT>>
{
    type Item = InContext<CONTEXT, ELEMENT>;

    fn next(&mut self) -> Option<InContext<CONTEXT, ELEMENT>> {
        self.1.next().map(|element| InContext(self.0, element))
    }
}

impl<LEAF, ELEMENT: ReadInContext<LEAF>> ReadInContext<LEAF> for Vec<ELEMENT> {
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.sequence(ElementsInContext(context, self.into_iter()))
    }
}

/// The fields of a record, as a list of [`Entry`] values.
///
/// A record of an email and a list of tags is
/// `HList![Entry<Email>, Entry<Tags>]`. Each field is given with the
/// context that encloses the record.
pub trait EntryList<LEAF> {
    /// Gives `visitor` each field, in order, each with `context`.
    fn read_entries_in_context<CONTEXT: EnclosingContext, VISITOR: EntryVisitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

impl<LEAF> EntryList<LEAF> for HNil {
    fn read_entries_in_context<CONTEXT: EnclosingContext, VISITOR: EntryVisitor<LEAF>>(
        self,
        _: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        Ok(visitor)
    }
}

impl<LEAF, VALUE: ReadInContext<LEAF>, REST: EntryList<LEAF>> EntryList<LEAF>
    for HCons<Entry<VALUE>, REST>
{
    fn read_entries_in_context<CONTEXT: EnclosingContext, VISITOR: EntryVisitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        let HCons(entry, rest) = self;
        let (key, value) = entry.into_parts();
        rest.read_entries_in_context(context, visitor.entry(key, InContext(context, value))?)
    }
}

impl<LEAF, CONTEXT: EnclosingContext, ENTRIES: EntryList<LEAF>> MapReader<LEAF>
    for InContext<CONTEXT, Map<ENTRIES>>
{
    fn read_entries<VISITOR: EntryVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        let InContext(context, map) = self;
        map.into_entries().read_entries_in_context(context, visitor)
    }
}

impl<LEAF, ENTRIES: EntryList<LEAF>> ReadInContext<LEAF> for Map<ENTRIES> {
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.map(InContext(context, self))
    }
}

/// A value in the clear has no context. So the visitor is given the value
/// alone, as its own type. A record with a passthrough field has one, such
/// as the `id` of a user.
impl<LEAF, T> ReadInContext<LEAF> for Passthrough<T>
where
    T: Encrypt,
{
    fn read_in_context<CONTEXT: EnclosingContext, VISITOR: Visitor<LEAF>>(
        self,
        _: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.passthrough(self.into_value())
    }
}

/// A whole output is read in `NoContext`.
impl<CIPHERTEXT: IntoLeaf, TERMS: TermList, LABELS: LabelList> Reader<CIPHERTEXT::Leaf>
    for Encrypted<CIPHERTEXT, TERMS, LABELS>
{
    fn read<VISITOR: Visitor<CIPHERTEXT::Leaf>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}

/// A value with no ciphertext alone is a whole output, read in
/// `NoContext` with any leaf type.
impl<LEAF, TERMS, LABELS> Reader<LEAF> for Encrypted<NoCiphertext, TERMS, LABELS>
where
    TERMS: TermList,
    LABELS: LabelList,
{
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}

impl<LEAF, LABELS: LabelList, INNER: ReadInContext<LEAF>> Reader<LEAF>
    for UnderContext<LABELS, INNER>
{
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}

impl<LEAF, ELEMENT: ReadInContext<LEAF>> Reader<LEAF> for Vec<ELEMENT> {
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}

impl<LEAF, ENTRIES: EntryList<LEAF>> Reader<LEAF> for Map<ENTRIES> {
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}

/// A value in the clear alone is a whole output. The typed output of a
/// passthrough declaration that states its plaintext is one.
impl<LEAF, T> Reader<LEAF> for Passthrough<T>
where
    T: Encrypt,
{
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        self.read_in_context(NoContext, visitor)
    }
}
