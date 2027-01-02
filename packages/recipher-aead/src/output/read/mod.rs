//! The reader traits: how a visitor is given an output.
//!
//! A developer calls these traits and does not implement them. This crate
//! implements each one for every shape:
//!
//! - [`Reader`] gives a shape to a [`Visitor`].
//! - [`OutputsReader`] gives the parts of one encrypted value to an
//!   [`OutputVisitor`].
//! - [`SequenceReader`] gives the elements of a sequence one at a time.
//! - [`MapReader`] gives the fields of a record to an [`EntryVisitor`].
//!
//! The submodule `context` has the impls. It also has the context that the
//! impls pass down from each enclosing
//! [`UnderContext`](crate::output::UnderContext) while they read.

mod context;

use super::visitor::{EntryVisitor, OutputVisitor, Transcode, Visitor};

/// A shape that a [`Visitor`] can read: a whole output, or a shape inside
/// one.
///
/// A whole output is what the engine returns when it encrypts one
/// declaration. Every shape of this module is a `Reader`: an
/// [`Encrypted`](crate::output::Encrypted) value, a `Vec` of shapes, a
/// [`Map`](crate::output::Map) of shapes, and an
/// [`UnderContext`](crate::output::UnderContext) around a shape. So is a
/// [`Passthrough`](crate::output::Passthrough) value, the typed output of
/// a passthrough declaration. So is an
/// [`EncryptedQuery`](crate::output::EncryptedQuery), the output of a
/// query. So is each element of a sequence, and each field of a record,
/// that a visitor is given. The program that stores an output calls [`read`](Reader::read)
/// with the visitor of its stored type.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, Reader, Term,
///     UnsupportedShape, Visitor,
/// };
///
/// /// The sealed bytes of one value. It is its own leaf.
/// #[derive(Debug, PartialEq)]
/// struct Sealed(&'static str);
///
/// impl IntoLeaf for Sealed {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self
///     }
/// }
///
/// /// Stores one encrypted value as its ciphertext.
/// struct CiphertextOnly;
///
/// impl Visitor<Sealed> for CiphertextOnly {
///     type Value = &'static str;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<&'static str, UnsupportedShape> {
///         reader.read_outputs(Found(None))?.0.ok_or(UnsupportedShape)
///     }
/// }
///
/// struct Found(Option<&'static str>);
///
/// impl OutputVisitor<Sealed> for Found {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
///         Ok(Found(Some(ciphertext.0)))
///     }
///     fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let email: Encrypted<Sealed> = Encrypted::from_parts(Sealed("ciphertext"), Path::empty(), list![], list![]);
/// assert_eq!(email.read(CiphertextOnly), Ok("ciphertext"), "the visitor should be given the ciphertext");
/// ```
pub trait Reader<LEAF> {
    /// Gives this shape to `visitor`, and returns the stored form that the
    /// visitor builds.
    ///
    /// `read` takes any visitor of the leaf type. So the compiler does not
    /// check the shape against the stored type that the visitor builds.
    /// [`transcode`](Reader::transcode) is the checked route.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns. For a shape that the
    /// visitor does not store, that is its [`UnsupportedShape`](crate::output::UnsupportedShape).
    fn read<VISITOR: Visitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error>;

    /// Builds the stored value `STORED` from this shape, with the visitor
    /// that `STORED` names.
    ///
    /// Write `STORED` as the type of the result, or name it:
    /// `output.transcode::<STORED>()`. A shape that `STORED` is not built
    /// from does not compile: see [`Transcode`].
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor of `STORED` returns.
    fn transcode<STORED>(self) -> Result<STORED, <STORED::Visitor as Visitor<LEAF>>::Error>
    where
        Self: Sized,
        STORED: Transcode<LEAF, Self>,
    {
        self.read(STORED::visitor())
    }
}

/// The parts of one encrypted value, ready to give to an [`OutputVisitor`].
///
/// One encrypted value is one [`Encrypted`](crate::output::Encrypted): a
/// sealed email with its equality term and its tenant label, for example.
/// Its parts are the leaf of its ciphertext, its full path, its labels, and
/// its terms.
/// A [`Visitor`] is given an `OutputsReader` in
/// [`Visitor::encrypted`]. The labels
/// and the path segments of each enclosing
/// [`UnderContext`](crate::output::UnderContext) are part of it too.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, PathSegment, Reader, Term,
///     UnderContext, UnsupportedShape, Visitor,
/// };
///
/// /// The sealed bytes of one value. It is its own leaf.
/// #[derive(Debug, PartialEq)]
/// struct Sealed(&'static str);
///
/// impl IntoLeaf for Sealed {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self
///     }
/// }
///
/// const USERS: PathSegment = PathSegment::from_static("users");
/// const EMAIL: PathSegment = PathSegment::from_static("email");
///
/// /// Stores one encrypted value as its full path.
/// struct PathOf;
///
/// impl Visitor<Sealed> for PathOf {
///     type Value = Path;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<Path, UnsupportedShape> {
///         Ok(reader.read_outputs(FullPath(Path::empty()))?.0)
///     }
/// }
///
/// struct FullPath(Path);
///
/// impl OutputVisitor<Sealed> for FullPath {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(self, _: Sealed) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn path(self, path: Path) -> Result<Self, UnsupportedShape> {
///         Ok(FullPath(path))
///     }
///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// // The segment `users` is stated on the context. The segment `email` is
/// // stated on the encrypted value.
/// let email = UnderContext::new(
///     Path::from_segments(vec![USERS]),
///     list![],
///     Encrypted::from_parts(Sealed("ciphertext"), Path::from_segments(vec![EMAIL]), list![], list![]),
/// );
/// assert_eq!(
///     email.read(PathOf),
///     Ok(Path::from_segments(vec![USERS, EMAIL])),
///     "the visitor should be given the full path",
/// );
/// ```
pub trait OutputsReader<LEAF> {
    /// Gives `visitor` each part of the encrypted value, and returns the
    /// visitor.
    ///
    /// The visitor is given, in this order:
    ///
    /// 1. the leaf of the ciphertext ([`IntoLeaf`](crate::output::IntoLeaf)).
    ///    A value with no ciphertext
    ///    ([`NoCiphertext`](crate::output::NoCiphertext)) gives none;
    /// 2. the full labelled path, when it has a segment;
    /// 3. each label of each enclosing
    ///    [`UnderContext`](crate::output::UnderContext), outermost first,
    ///    and then each label of the encrypted value;
    /// 4. each term of the encrypted value.
    ///
    /// # Errors
    ///
    /// Returns the first error that the visitor returns. No later part is
    /// given to the visitor.
    fn read_outputs<VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

/// The elements of a sequence, such as the rows of a table, one at a time.
///
/// A [`Visitor`] is given a `SequenceReader` in
/// [`Visitor::sequence`]. Each element is a
/// [`Reader`], so a nested shape is read the same way. Each element has
/// the context of each [`UnderContext`](crate::output::UnderContext) that
/// encloses the sequence.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, IntoLeaf, Path, Reader, SequenceReader, UnsupportedShape, Visitor};
///
/// /// The sealed bytes of one value. It is its own leaf.
/// #[derive(Debug, PartialEq)]
/// struct Sealed(&'static str);
///
/// impl IntoLeaf for Sealed {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self
///     }
/// }
///
/// /// Stores a sequence as its length.
/// struct Length;
///
/// impl Visitor<Sealed> for Length {
///     type Value = usize;
///     type Error = UnsupportedShape;
///
///     fn sequence<READER: SequenceReader<Sealed>>(self, mut elements: READER) -> Result<usize, UnsupportedShape> {
///         Ok(std::iter::from_fn(|| elements.next()).count())
///     }
/// }
///
/// let value = |ciphertext| Encrypted::from_parts(Sealed(ciphertext), Path::empty(), list![], list![]);
/// assert_eq!(vec![value("a"), value("b")].read(Length), Ok(2), "each element should be given");
/// ```
pub trait SequenceReader<LEAF> {
    /// One element of the sequence: a shape that any [`Visitor`] can read.
    type Item: Reader<LEAF>;

    /// Returns the next element, in the order of the sequence.
    fn next(&mut self) -> Option<Self::Item>;
}

/// The fields of a record, such as one row, ready to give to an
/// [`EntryVisitor`].
///
/// A [`Visitor`] is given a `MapReader` in
/// [`Visitor::map`]. The record is a
/// [`Map`](crate::output::Map). Each field has the context of each
/// [`UnderContext`](crate::output::UnderContext) that encloses the record.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Entry, EntryVisitor, IntoLeaf, Map, MapReader, Path, Reader, UnsupportedShape, Visitor,
/// };
///
/// /// The sealed bytes of one value. It is its own leaf.
/// #[derive(Debug, PartialEq)]
/// struct Sealed(&'static str);
///
/// impl IntoLeaf for Sealed {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self
///     }
/// }
///
/// /// Stores a record as its keys.
/// struct Keys;
///
/// impl Visitor<Sealed> for Keys {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn map<READER: MapReader<Sealed>>(self, record: READER) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(record.read_entries(Names(Vec::new()))?.0)
///     }
/// }
///
/// struct Names(Vec<String>);
///
/// impl EntryVisitor<Sealed> for Names {
///     type Error = UnsupportedShape;
///
///     fn entry<READER: Reader<Sealed>>(mut self, key: &str, _: READER) -> Result<Self, UnsupportedShape> {
///         self.0.push(key.to_owned());
///         Ok(self)
///     }
/// }
///
/// let value = |ciphertext| Encrypted::from_parts(Sealed(ciphertext), Path::empty(), list![], list![]);
/// let user = Map::new(list![Entry::new("email", value("ada")), Entry::new("name", value("Ada"))]);
/// assert_eq!(user.read(Keys), Ok(vec!["email".to_owned(), "name".to_owned()]), "the keys should be in the order of the record");
/// ```
pub trait MapReader<LEAF> {
    /// Gives `visitor` each field, in the order of the record, and returns
    /// the visitor.
    ///
    /// # Errors
    ///
    /// Returns the first error that `visitor` returns. No later field is
    /// given to it.
    fn read_entries<VISITOR: EntryVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}
