//! How each typed shape is read, and how the labels and the path from
//! outside a value reach the visitor of that value.
//!
//! A caller names none of these items. The ones that a public impl names
//! are public in this private module, so no other crate can name them.

use super::hlist::{HCons, HNil};
use super::kind::{LabelList, TermList};
use super::shape::{Encrypted, Entry, Map, Under};
use super::visitor::{
    EntryVisitor, MapReader, OutputVisitor, OutputsReader, Reader, SequenceReader, Visitor,
};

/// The labels and the path of every [`Under`] around the shape that is
/// read. The reader builds it on the way down, and nothing stores it.
pub trait Outer: Copy {
    /// Gives `visitor` each label from outside, outermost first.
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error>;

    /// Returns each labelled path segment from outside, outermost first,
    /// and then the segments of `own`.
    fn full_path(self, own: Vec<String>) -> Vec<String>;
}

/// Nothing is outside: the shape is the whole output.
#[derive(Clone, Copy)]
pub struct Top;

impl Outer for Top {
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        Ok(visitor)
    }

    fn full_path(self, own: Vec<String>) -> Vec<String> {
        own
    }
}

/// The parts of one [`Under`], borrowed, inside what `O` has.
pub struct Inside<'a, Labels, O> {
    path: &'a [String],
    labels: &'a Labels,
    outer: O,
}

impl<Labels, O: Copy> Clone for Inside<'_, Labels, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Labels, O: Copy> Copy for Inside<'_, Labels, O> {}

impl<Labels: LabelList, O: Outer> Outer for Inside<'_, Labels, O> {
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        self.labels.read_labels(self.outer.read_labels(visitor)?)
    }

    fn full_path(self, own: Vec<String>) -> Vec<String> {
        let mut path = self.path.to_vec();
        path.extend(own);
        self.outer.full_path(path)
    }
}

/// A typed shape, read under what is outside it.
pub trait ReadUnder<Leaf> {
    /// Gives this shape to `visitor`, under `outer`.
    fn read_under<O: Outer, V: Visitor<Leaf>>(
        self,
        outer: O,
        visitor: V,
    ) -> Result<V::Value, V::Error>;
}

/// A shape with what is outside it. A visitor is given one for a value,
/// for an element of a sequence, and for a field of a record.
pub struct In<O, T>(O, T);

impl<Leaf, O: Outer, T: ReadUnder<Leaf>> Reader<Leaf> for In<O, T> {
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error> {
        self.1.read_under(self.0, visitor)
    }
}

/// The visitor is given what is outside first, and then what the value
/// has.
impl<Leaf, O: Outer, Ts: TermList, Ls: LabelList> OutputsReader<Leaf>
    for In<O, Encrypted<Leaf, Ts, Ls>>
{
    fn read_outputs<V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        let In(outer, value) = self;
        let (sealed, own_path, terms, labels) = value.into_parts();
        let visitor = visitor.sealed(sealed)?;
        let path = outer.full_path(own_path);
        let visitor = if path.is_empty() {
            visitor
        } else {
            visitor.path(path)?
        };
        let visitor = outer.read_labels(visitor)?;
        let visitor = labels.read_labels(visitor)?;
        terms.read_terms(visitor)
    }
}

impl<Leaf, Ts: TermList, Ls: LabelList> ReadUnder<Leaf> for Encrypted<Leaf, Ts, Ls> {
    fn read_under<O: Outer, V: Visitor<Leaf>>(
        self,
        outer: O,
        visitor: V,
    ) -> Result<V::Value, V::Error> {
        visitor.encrypted(In(outer, self))
    }
}

/// The parts of an `Under` go outside everything in it.
impl<Leaf, Ls: LabelList, Inner: ReadUnder<Leaf>> ReadUnder<Leaf> for Under<Ls, Inner> {
    fn read_under<O: Outer, V: Visitor<Leaf>>(
        self,
        outer: O,
        visitor: V,
    ) -> Result<V::Value, V::Error> {
        let (path, labels, inner) = self.into_parts();
        let inside = Inside {
            path: &path,
            labels: &labels,
            outer,
        };
        inner.read_under(inside, visitor)
    }
}

/// The elements of a sequence, each with what is outside the sequence.
pub struct Items<O, I>(O, I);

impl<Leaf, O: Outer, T: ReadUnder<Leaf>> SequenceReader<Leaf> for Items<O, std::vec::IntoIter<T>> {
    type Item = In<O, T>;

    fn next(&mut self) -> Option<In<O, T>> {
        self.1.next().map(|item| In(self.0, item))
    }
}

impl<Leaf, T: ReadUnder<Leaf>> ReadUnder<Leaf> for Vec<T> {
    fn read_under<O: Outer, V: Visitor<Leaf>>(
        self,
        outer: O,
        visitor: V,
    ) -> Result<V::Value, V::Error> {
        visitor.sequence(Items(outer, self.into_iter()))
    }
}

/// The entries of a typed record.
pub trait EntryList<Leaf> {
    /// Gives `entries` each entry, in order, each with what is outside the
    /// record.
    fn read_each<O: Outer, E: EntryVisitor<Leaf>>(
        self,
        outer: O,
        entries: E,
    ) -> Result<E, E::Error>;
}

impl<Leaf> EntryList<Leaf> for HNil {
    fn read_each<O: Outer, E: EntryVisitor<Leaf>>(self, _: O, entries: E) -> Result<E, E::Error> {
        Ok(entries)
    }
}

impl<Leaf, V: ReadUnder<Leaf>, Rest: EntryList<Leaf>> EntryList<Leaf> for HCons<Entry<V>, Rest> {
    fn read_each<O: Outer, E: EntryVisitor<Leaf>>(
        self,
        outer: O,
        entries: E,
    ) -> Result<E, E::Error> {
        let HCons(entry, rest) = self;
        let (key, value) = entry.into_parts();
        rest.read_each(outer, entries.entry(key, In(outer, value))?)
    }
}

impl<Leaf, O: Outer, Es: EntryList<Leaf>> MapReader<Leaf> for In<O, Map<Es>> {
    fn read_entries<E: EntryVisitor<Leaf>>(self, entries: E) -> Result<E, E::Error> {
        let In(outer, map) = self;
        map.into_entries().read_each(outer, entries)
    }
}

impl<Leaf, Es: EntryList<Leaf>> ReadUnder<Leaf> for Map<Es> {
    fn read_under<O: Outer, V: Visitor<Leaf>>(
        self,
        outer: O,
        visitor: V,
    ) -> Result<V::Value, V::Error> {
        visitor.map(In(outer, self))
    }
}

/// A whole output is read with nothing outside it.
impl<Leaf, Ts: TermList, Ls: LabelList> Reader<Leaf> for Encrypted<Leaf, Ts, Ls> {
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error> {
        self.read_under(Top, visitor)
    }
}

impl<Leaf, Ls: LabelList, Inner: ReadUnder<Leaf>> Reader<Leaf> for Under<Ls, Inner> {
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error> {
        self.read_under(Top, visitor)
    }
}

impl<Leaf, T: ReadUnder<Leaf>> Reader<Leaf> for Vec<T> {
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error> {
        self.read_under(Top, visitor)
    }
}

impl<Leaf, Es: EntryList<Leaf>> Reader<Leaf> for Map<Es> {
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error> {
        self.read_under(Top, visitor)
    }
}
