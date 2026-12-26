//! The visitor: what builds a stored value from an output, and what reads
//! an output into it.

use crate::frame::PassthroughFrame;

use super::kind::{Label, Term};

/// The refusal of a shape that a visitor does not take.
///
/// Each method of [`Visitor`] returns it by default, through the visitor's
/// own error type. A visitor of one value returns it for a sequence, say.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Reader, UnsupportedShape, Visitor};
///
/// /// Takes one value, and no other shape.
/// struct OneValue;
///
/// impl Visitor<&'static str> for OneValue {
///     type Value = ();
///     type Error = UnsupportedShape;
/// }
///
/// let rows: Vec<Encrypted<&str>> = vec![Encrypted::from_parts("a", Vec::new(), list![], list![])];
/// assert_eq!(rows.read(OneValue), Err(UnsupportedShape), "a sequence should be refused");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("destination does not support this encrypted output shape")]
pub struct UnsupportedShape;

/// An output that a [`Visitor`] can read.
///
/// Every typed shape is one: an [`Encrypted`](crate::output::Encrypted)
/// value, a `Vec` of shapes, a [`Map`](crate::output::Map) of shapes, and an
/// [`Under`](crate::output::Under) around a shape. So is each element of a
/// sequence and each field of a record that a visitor is given.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, OutputVisitor, OutputsReader, Label, Reader, Term, UnsupportedShape, Visitor};
///
/// /// Returns the sealed leaf of one value.
/// struct SealedOf;
///
/// impl Visitor<&'static str> for SealedOf {
///     type Value = &'static str;
///     type Error = UnsupportedShape;
///
///     fn encrypted<R: OutputsReader<&'static str>>(self, outputs: R) -> Result<&'static str, UnsupportedShape> {
///         outputs.read_outputs(Sealed(None))?.0.ok_or(UnsupportedShape)
///     }
/// }
///
/// struct Sealed(Option<&'static str>);
///
/// impl OutputVisitor<&'static str> for Sealed {
///     type Error = UnsupportedShape;
///
///     fn sealed(self, sealed: &'static str) -> Result<Self, UnsupportedShape> {
///         Ok(Sealed(Some(sealed)))
///     }
///     fn path(self, _: Vec<String>) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn label<L: Label>(self, _: &L) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<T: Term>(self, _: T) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let stored: Encrypted<&str> = Encrypted::from_parts("sealed", Vec::new(), list![], list![]);
/// assert_eq!(stored.read(SealedOf), Ok("sealed"), "the visitor should be given the leaf");
/// ```
pub trait Reader<Leaf> {
    /// Gives this output to `visitor`, and returns what the visitor builds.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns. For a shape that the
    /// visitor does not take, that is its [`UnsupportedShape`].
    fn read<V: Visitor<Leaf>>(self, visitor: V) -> Result<V::Value, V::Error>;
}

/// What builds a stored value from an output, such as a type of a database.
///
/// `Leaf` is the type of the sealed leaf. Each method has a default that
/// refuses with [`UnsupportedShape`], so a visitor implements only the
/// shapes that it stores. A visitor of one value then refuses a sequence.
///
/// No method is for an [`Under`](crate::output::Under). A visitor is given
/// the labels and the path of each `Under` with each value inside it. A
/// visitor cannot tell where a label is stored.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Entry, EntryVisitor, Label, Map, MapReader, OutputVisitor,
///     OutputsReader, Reader, SequenceReader, Term, UnsupportedShape, Visitor,
/// };
///
/// /// Counts the sealed values in any shape.
/// struct Count;
///
/// impl Visitor<&'static str> for Count {
///     type Value = usize;
///     type Error = UnsupportedShape;
///
///     fn encrypted<R: OutputsReader<&'static str>>(self, _: R) -> Result<usize, UnsupportedShape> {
///         Ok(1)
///     }
///
///     fn sequence<R: SequenceReader<&'static str>>(self, mut items: R) -> Result<usize, UnsupportedShape> {
///         let mut count = 0;
///         while let Some(item) = items.next() {
///             count += item.read(Count)?;
///         }
///         Ok(count)
///     }
///
///     fn map<R: MapReader<&'static str>>(self, entries: R) -> Result<usize, UnsupportedShape> {
///         Ok(entries.read_entries(Sum(0))?.0)
///     }
/// }
///
/// struct Sum(usize);
///
/// impl EntryVisitor<&'static str> for Sum {
///     type Error = UnsupportedShape;
///
///     fn entry<R: Reader<&'static str>>(self, _: &str, node: R) -> Result<Self, UnsupportedShape> {
///         Ok(Sum(self.0 + node.read(Count)?))
///     }
/// }
///
/// let value = |sealed| Encrypted::from_parts(sealed, Vec::new(), list![], list![]);
/// let user = Map::new(list![
///     Entry::new("email", value("ada")),
///     Entry::new("tags", vec![value("a"), value("b")]),
/// ]);
/// assert_eq!(vec![user].read(Count), Ok(3), "every sealed value should be counted");
/// ```
pub trait Visitor<Leaf>: Sized {
    /// The stored value that this visitor builds.
    type Value;

    /// The error of this visitor. A refusal of a shape converts to it.
    type Error: From<UnsupportedShape>;

    /// One value: its sealed leaf, its full path, its labels, and its terms.
    /// The reader gives them to an [`OutputVisitor`].
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn encrypted<R: OutputsReader<Leaf>>(self, _: R) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// A sequence, read one element at a time. Each element is a shape.
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn sequence<R: SequenceReader<Leaf>>(self, _: R) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// A record, read one entry at a time. The reader gives each entry to
    /// an [`EntryVisitor`].
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn map<R: MapReader<Leaf>>(self, _: R) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// Passthrough data, as the frame of its subtree. Passthrough data is
    /// not encrypted and not authenticated. The reader gives it as it was
    /// given.
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn passthrough(self, _: PassthroughFrame) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }
}

/// The parts of one value. A [`Visitor`] is given them in
/// [`Visitor::encrypted`].
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Label, OutputVisitor, OutputsReader, Reader, Term, UnsupportedShape,
///     Visitor,
/// };
///
/// /// Returns the full path of one value.
/// struct PathOf;
///
/// impl Visitor<&'static str> for PathOf {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn encrypted<R: OutputsReader<&'static str>>(self, outputs: R) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(outputs.read_outputs(Segments(Vec::new()))?.0)
///     }
/// }
///
/// struct Segments(Vec<String>);
///
/// impl OutputVisitor<&'static str> for Segments {
///     type Error = UnsupportedShape;
///
///     fn sealed(self, _: &'static str) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn path(self, segments: Vec<String>) -> Result<Self, UnsupportedShape> {
///         Ok(Segments(segments))
///     }
///     fn label<L: Label>(self, _: &L) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<T: Term>(self, _: T) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let stored: Encrypted<&str> = Encrypted::from_parts("sealed", vec!["email".to_owned()], list![], list![]);
/// assert_eq!(stored.read(PathOf), Ok(vec!["email".to_owned()]), "the visitor should be given the path");
/// ```
pub trait OutputsReader<Leaf> {
    /// Gives `visitor` each part of the value, and returns the visitor.
    ///
    /// The visitor is given, in this order:
    ///
    /// 1. the sealed leaf;
    /// 2. the full labelled path, when it has a segment;
    /// 3. each label from outside the value, outermost first, and then
    ///    each label of the value;
    /// 4. each term of the value.
    ///
    /// # Errors
    ///
    /// Returns the first error that the visitor returns. No later part is
    /// given to the visitor.
    fn read_outputs<V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error>;
}

/// What is given each part of one value, each as its own type.
///
/// One generic method takes every kind of label, and one takes every kind
/// of term. So a new kind needs no change to this trait.
///
/// The labels, the terms, and the path are not encrypted, and nothing here
/// authenticates them. Only the sealed leaf is authenticated.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, HList, Label, OutputVisitor, OutputsReader, Reader, Term,
///     UnsupportedShape, Visitor,
/// };
///
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// /// Writes each label as its key and the JSON of its value.
/// struct Labels;
///
/// impl Visitor<&'static str> for Labels {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn encrypted<R: OutputsReader<&'static str>>(self, outputs: R) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(outputs.read_outputs(Written(Vec::new()))?.0)
///     }
/// }
///
/// struct Written(Vec<String>);
///
/// impl OutputVisitor<&'static str> for Written {
///     type Error = UnsupportedShape;
///
///     fn sealed(self, _: &'static str) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn path(self, _: Vec<String>) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn label<L: Label>(mut self, label: &L) -> Result<Self, UnsupportedShape> {
///         let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
///         self.0.push(format!("{}={value}", L::KEY));
///         Ok(self)
///     }
///     fn term<T: Term>(self, _: T) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let stored: Encrypted<&str, HList![], HList![TenantId]> =
///     Encrypted::from_parts("sealed", Vec::new(), list![], list![TenantId(42)]);
/// assert_eq!(stored.read(Labels), Ok(vec!["tenant_id=42".to_owned()]), "the label should be written");
/// ```
pub trait OutputVisitor<Leaf>: Sized {
    /// The error of this visitor.
    type Error;

    /// The sealed leaf of the value.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the leaf.
    fn sealed(self, sealed: Leaf) -> Result<Self, Self::Error>;

    /// The full labelled path of the value: the segments from outside it,
    /// outermost first, and then its own.
    ///
    /// Not called when the path has no segment.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the path.
    fn path(self, segments: Vec<String>) -> Result<Self, Self::Error>;

    /// One label, of any kind. Called for each label from outside the
    /// value, outermost first, and then for each label of the value, in
    /// the order of its list.
    ///
    /// The label is borrowed, because one label can be over many values.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the label.
    fn label<L: Label>(self, label: &L) -> Result<Self, Self::Error>;

    /// One term, of any kind. Called for each term of the value, in the
    /// order of its list.
    ///
    /// Inside this method the only fact about `T` is that it is a [`Term`].
    /// A visitor that stores a kind it names gets the real type with
    /// [`Term::downcast`], and refuses or tries another kind when that
    /// fails. A visitor that names no kind writes the term as `T::KEY` and
    /// [`Term::into_bytes`].
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the term, such as a
    /// kind of term that it does not store.
    fn term<T: Term>(self, term: T) -> Result<Self, Self::Error>;
}

/// The elements of a sequence. A [`Visitor`] is given them in
/// [`Visitor::sequence`]. Each element is a [`Reader`], so a nested shape is
/// read the same way.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Reader, SequenceReader, UnsupportedShape, Visitor};
///
/// /// Counts the elements of a sequence.
/// struct Length;
///
/// impl Visitor<&'static str> for Length {
///     type Value = usize;
///     type Error = UnsupportedShape;
///
///     fn sequence<R: SequenceReader<&'static str>>(self, mut items: R) -> Result<usize, UnsupportedShape> {
///         Ok(std::iter::from_fn(|| items.next()).count())
///     }
/// }
///
/// let value = |sealed| Encrypted::from_parts(sealed, Vec::new(), list![], list![]);
/// assert_eq!(vec![value("a"), value("b")].read(Length), Ok(2), "each element should be given");
/// ```
pub trait SequenceReader<Leaf> {
    /// One element of the sequence.
    type Item: Reader<Leaf>;

    /// Returns the next element, in the order of the sequence.
    fn next(&mut self) -> Option<Self::Item>;
}

/// The entries of a record. A [`Visitor`] is given them in
/// [`Visitor::map`].
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Entry, EntryVisitor, Map, MapReader, Reader, UnsupportedShape, Visitor,
/// };
///
/// /// Returns the keys of a record.
/// struct Keys;
///
/// impl Visitor<&'static str> for Keys {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn map<R: MapReader<&'static str>>(self, entries: R) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(entries.read_entries(Names(Vec::new()))?.0)
///     }
/// }
///
/// struct Names(Vec<String>);
///
/// impl EntryVisitor<&'static str> for Names {
///     type Error = UnsupportedShape;
///
///     fn entry<R: Reader<&'static str>>(mut self, key: &str, _: R) -> Result<Self, UnsupportedShape> {
///         self.0.push(key.to_owned());
///         Ok(self)
///     }
/// }
///
/// let value = |sealed| Encrypted::from_parts(sealed, Vec::new(), list![], list![]);
/// let user = Map::new(list![Entry::new("email", value("ada")), Entry::new("name", value("Ada"))]);
/// assert_eq!(user.read(Keys), Ok(vec!["email".to_owned(), "name".to_owned()]), "the keys should be in the order of the record");
/// ```
pub trait MapReader<Leaf> {
    /// Gives `entries` each entry, in the order of the record, and returns
    /// it.
    ///
    /// # Errors
    ///
    /// Returns the first error that `entries` returns. No later entry is
    /// given to it.
    fn read_entries<E: EntryVisitor<Leaf>>(self, entries: E) -> Result<E, E::Error>;
}

/// What is given each entry of a record: its key and its value.
///
/// See [`MapReader`] for an example.
pub trait EntryVisitor<Leaf>: Sized {
    /// The error of this visitor.
    type Error;

    /// One entry. The value is a [`Reader`]: read it with any visitor.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the entry.
    fn entry<R: Reader<Leaf>>(self, key: &str, node: R) -> Result<Self, Self::Error>;
}
