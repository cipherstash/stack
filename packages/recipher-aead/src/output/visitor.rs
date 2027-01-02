//! The three visitor traits, and the refusal of a shape that a visitor does
//! not store.
//!
//! A developer implements these traits to build a stored form from an
//! output. The module docs of [`output`](crate::output) say which trait
//! does what.

use super::label::Label;
use super::path::Path;
use super::read::{MapReader, OutputsReader, Reader, SequenceReader};
use super::term::Term;
use crate::Encrypt;
use core::marker::PhantomData;

/// The refusal of a shape that a visitor does not store.
///
/// Each method of [`Visitor`] returns it by default, through the visitor's
/// own error type. A visitor that stores one encrypted value refuses a
/// sequence this way, for example.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, IntoLeaf, OutputsReader, Path, Reader, UnsupportedShape, Visitor};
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
/// /// Stores one encrypted value. Every other shape is refused by default.
/// struct OneValue;
///
/// impl Visitor<Sealed> for OneValue {
///     type Value = ();
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, _: READER) -> Result<(), UnsupportedShape> {
///         Ok(())
///     }
/// }
///
/// let email = || Encrypted::from_parts(Sealed("ciphertext"), Path::empty(), list![], list![]);
/// assert_eq!(email().read(OneValue), Ok(()), "one encrypted value should be stored");
/// assert_eq!(vec![email()].read(OneValue), Err(UnsupportedShape), "a sequence should be refused");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("destination does not support this encrypted output shape")]
pub struct UnsupportedShape;

/// Builds the stored form of a whole output, such as a row or an EQL value.
///
/// An output is what the engine returns when it encrypts one declaration.
/// It can be one encrypted value, a sequence, a record, or any nesting of
/// them. A `Visitor` is given each of these shapes in turn. It is the trait
/// that a stored type implements.
///
/// | Trait | Implement it to | It is given |
/// |---|---|---|
/// | `Visitor` | build the stored form of a whole output | each shape: an encrypted value, a sequence, or a record |
/// | [`OutputVisitor`] | build the stored form of one encrypted value | the parts of that value: the leaf of its ciphertext, its path, its labels, and its terms |
/// | [`EntryVisitor`] | read the fields of one record | each field: its key and its shape |
///
/// A stored type of one encrypted value, such as an EQL `TextEq` value,
/// implements `Visitor::encrypted`. That method reads the parts of the value
/// with an `OutputVisitor`.
///
/// `LEAF` is the type of the leaf of each ciphertext: the sealed bytes of
/// one value, without the type of its plaintext. A visitor can be generic
/// over `LEAF`. Each method has a default that refuses with [`UnsupportedShape`]. So a visitor
/// implements only the shapes that it stores.
///
/// No method is for an [`UnderContext`](crate::output::UnderContext). The
/// labels and the path of each `UnderContext` reach the `OutputVisitor` of
/// each encrypted value inside it. A visitor cannot tell where a label is
/// stored.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Entry, EntryVisitor, IntoLeaf, Map, MapReader, OutputsReader, Path, Reader,
///     SequenceReader, UnsupportedShape, Visitor,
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
/// /// Counts the encrypted values in any shape.
/// struct Count;
///
/// impl Visitor<Sealed> for Count {
///     type Value = usize;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, _: READER) -> Result<usize, UnsupportedShape> {
///         Ok(1)
///     }
///
///     fn sequence<READER: SequenceReader<Sealed>>(self, mut elements: READER) -> Result<usize, UnsupportedShape> {
///         let mut count = 0;
///         while let Some(element) = elements.next() {
///             count += element.read(Count)?;
///         }
///         Ok(count)
///     }
///
///     fn map<READER: MapReader<Sealed>>(self, record: READER) -> Result<usize, UnsupportedShape> {
///         Ok(record.read_entries(Sum(0))?.0)
///     }
/// }
///
/// struct Sum(usize);
///
/// impl EntryVisitor<Sealed> for Sum {
///     type Error = UnsupportedShape;
///
///     fn entry<READER: Reader<Sealed>>(self, _: &str, field: READER) -> Result<Self, UnsupportedShape> {
///         Ok(Sum(self.0 + field.read(Count)?))
///     }
/// }
///
/// let value = |ciphertext| Encrypted::from_parts(Sealed(ciphertext), Path::empty(), list![], list![]);
/// let user = Map::new(list![
///     Entry::new("email", value("ada")),
///     Entry::new("tags", vec![value("a"), value("b")]),
/// ]);
/// assert_eq!(vec![user].read(Count), Ok(3), "every encrypted value should be counted");
/// ```
pub trait Visitor<LEAF>: Sized {
    /// The stored form that this visitor builds, such as a row or an EQL
    /// value.
    type Value;

    /// The error of this visitor. A refusal of a shape converts to it.
    type Error: From<UnsupportedShape>;

    /// One encrypted value. Read its parts with an [`OutputVisitor`],
    /// through [`OutputsReader::read_outputs`].
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn encrypted<READER: OutputsReader<LEAF>>(self, _: READER) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// A sequence, such as the rows of a table. Read one element at a time
    /// with [`SequenceReader::next`]. Each element is a shape.
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn sequence<READER: SequenceReader<LEAF>>(self, _: READER) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// A record, such as one row. Read its fields with an [`EntryVisitor`],
    /// through [`MapReader::read_entries`].
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn map<READER: MapReader<LEAF>>(self, _: READER) -> Result<Self::Value, Self::Error> {
        Err(UnsupportedShape.into())
    }

    /// A value in the clear: a field that a declaration stores with no
    /// encryption, such as the `id` of a record.
    ///
    /// The value walks itself ([`Encrypt`]). Each reader gives it in its
    /// own form:
    ///
    /// | Reader | `VALUE` |
    /// |---|---|
    /// | A typed output, [`Passthrough<T>`](crate::output::Passthrough) | The `T` itself, such as a `u64`. No frame is written |
    /// | A [`Tree`](crate::output::Tree), [`Tree::Passthrough`](crate::output::Tree::Passthrough) | The [`PassthroughFrame`](crate::frame::PassthroughFrame). Its walk parses the frame |
    ///
    /// A visitor that builds a `T` walks the value into the sink of `T`:
    /// `value.visit(T::sink().checked())`. A visitor that keeps a frame
    /// walks it into the sink of an [`OwnedFrame`](crate::OwnedFrame).
    ///
    /// The value is not encrypted, and nothing authenticates it. The reader
    /// gives it as the output has it.
    ///
    /// # Errors
    ///
    /// Refuses with [`UnsupportedShape`] unless overridden.
    fn passthrough<VALUE>(self, _: VALUE) -> Result<Self::Value, Self::Error>
    where
        VALUE: Encrypt,
    {
        Err(UnsupportedShape.into())
    }
}

/// Builds the stored form of one encrypted value from its parts.
///
/// One encrypted value is one [`Encrypted`](crate::output::Encrypted): a
/// sealed email with its equality term and its tenant label, for example.
/// Its parts are the leaf of its ciphertext, its path, its labels, and its
/// terms. A [`Visitor`] passes an `OutputVisitor` to
/// [`OutputsReader::read_outputs`] in [`Visitor::encrypted`]. Each part
/// then goes to one method, in the order that `read_outputs` gives.
///
/// | Trait | Implement it to | It is given |
/// |---|---|---|
/// | [`Visitor`] | build the stored form of a whole output | each shape: an encrypted value, a sequence, or a record |
/// | `OutputVisitor` | build the stored form of one encrypted value | the parts of that value: the leaf of its ciphertext, its path, its labels, and its terms |
/// | [`EntryVisitor`] | read the fields of one record | each field: its key and its shape |
///
/// One generic method takes every kind of label, and one takes every kind
/// of term. So a new kind needs no change to this trait.
///
/// The labels and the path are not encrypted, and nothing here
/// authenticates them. The ciphertext is authenticated. A term can have
/// sealed parts of its own: see [`Term`].
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, HList, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, Reader, Term,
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
/// /// Stores one encrypted value as its labels, each as its key and the JSON
/// /// of its value.
/// struct Labels;
///
/// impl Visitor<Sealed> for Labels {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(reader.read_outputs(Written(Vec::new()))?.0)
///     }
/// }
///
/// struct Written(Vec<String>);
///
/// impl OutputVisitor<Sealed> for Written {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(self, _: Sealed) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
///         let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
///         self.0.push(format!("{}={value}", LABEL::KEY));
///         Ok(self)
///     }
///     fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let email: Encrypted<Sealed, HList![], HList![TenantId]> =
///     Encrypted::from_parts(Sealed("ciphertext"), Path::empty(), list![], list![TenantId(42)]);
/// assert_eq!(email.read(Labels), Ok(vec!["tenant_id=42".to_owned()]), "the label should be written");
/// ```
pub trait OutputVisitor<LEAF>: Sized {
    /// The error of this visitor.
    type Error;

    /// The ciphertext of the encrypted value as its leaf: the sealed bytes
    /// of this value, without the type of its plaintext.
    ///
    /// Not called for a value with no ciphertext of its own, whose
    /// ciphertext is [`NoCiphertext`](crate::output::NoCiphertext). Not
    /// called for a query either. A visitor of a query has the leaf type
    /// `NoCiphertext`, and takes the value and ignores it.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the ciphertext.
    fn ciphertext(self, ciphertext: LEAF) -> Result<Self, Self::Error>;

    /// The full labelled path of the encrypted value, such as `users`,
    /// `email`. The segments of each enclosing
    /// [`UnderContext`](crate::output::UnderContext) come first, outermost
    /// first, and then the segments of the value itself.
    ///
    /// The visitor owns the path, so it can keep the path in the stored
    /// form with no copy. Each segment follows the rule of a
    /// [`PathSegment`](crate::output::PathSegment).
    ///
    /// Not called when the path has no segment.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the path.
    fn path(self, path: Path) -> Result<Self, Self::Error>;

    /// One label, of any kind. Called for each label of each enclosing
    /// [`UnderContext`](crate::output::UnderContext), outermost first. Then
    /// called for each label of the encrypted value, in the order of its
    /// list.
    ///
    /// The label is borrowed, because one label of an `UnderContext`
    /// applies to many encrypted values.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the label.
    fn label<LABEL: Label>(self, label: &LABEL) -> Result<Self, Self::Error>;

    /// One term, of any kind. Called for each term of the encrypted value,
    /// in the order of its list.
    ///
    /// Inside this method the only fact about `TERM` is that it is a
    /// [`Term`]. The visitor gets the real type with [`Term::downcast`], to
    /// the kind that it stores. When that fails, the visitor refuses the
    /// term or tries another kind.
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the term, such as a
    /// kind of term that it does not store.
    fn term<TERM: Term>(self, term: TERM) -> Result<Self, Self::Error>;
}

/// Reads the fields of one record, one field at a time.
///
/// A record is a [`Map`](crate::output::Map), such as one row of a table. A
/// [`Visitor`] passes an `EntryVisitor` to [`MapReader::read_entries`] in
/// [`Visitor::map`]. Each field then goes to [`entry`](EntryVisitor::entry),
/// with its key. The shape of the field is read with another visitor.
///
/// | Trait | Implement it to | It is given |
/// |---|---|---|
/// | [`Visitor`] | build the stored form of a whole output | each shape: an encrypted value, a sequence, or a record |
/// | [`OutputVisitor`] | build the stored form of one encrypted value | the parts of that value: the leaf of its ciphertext, its path, its labels, and its terms |
/// | `EntryVisitor` | read the fields of one record | each field: its key and its shape |
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, Entry, EntryVisitor, IntoLeaf, Map, MapReader, OutputsReader, Path, Reader,
///     SequenceReader, UnsupportedShape, Visitor,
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
/// /// Names the shape of a field.
/// struct ShapeName;
///
/// impl Visitor<Sealed> for ShapeName {
///     type Value = &'static str;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, _: READER) -> Result<&'static str, UnsupportedShape> {
///         Ok("encrypted value")
///     }
///
///     fn sequence<READER: SequenceReader<Sealed>>(self, _: READER) -> Result<&'static str, UnsupportedShape> {
///         Ok("sequence")
///     }
/// }
///
/// /// Lists the fields of a record, each with the shape of its value.
/// struct Fields(Vec<(String, &'static str)>);
///
/// impl EntryVisitor<Sealed> for Fields {
///     type Error = UnsupportedShape;
///
///     fn entry<READER: Reader<Sealed>>(mut self, key: &str, field: READER) -> Result<Self, UnsupportedShape> {
///         self.0.push((key.to_owned(), field.read(ShapeName)?));
///         Ok(self)
///     }
/// }
///
/// struct Record;
///
/// impl Visitor<Sealed> for Record {
///     type Value = Vec<(String, &'static str)>;
///     type Error = UnsupportedShape;
///
///     fn map<READER: MapReader<Sealed>>(self, record: READER) -> Result<Self::Value, UnsupportedShape> {
///         Ok(record.read_entries(Fields(Vec::new()))?.0)
///     }
/// }
///
/// let user = Map::new(list![
///     Entry::new("email", Encrypted::from_parts(Sealed("ada"), Path::empty(), list![], list![])),
///     Entry::new("tags", Vec::<Encrypted<Sealed>>::new()),
/// ]);
/// assert_eq!(
///     user.read(Record),
///     Ok(vec![("email".to_owned(), "encrypted value"), ("tags".to_owned(), "sequence")]),
///     "each field should be given with its key, in the order of the record",
/// );
/// ```
pub trait EntryVisitor<LEAF>: Sized {
    /// The error of this visitor.
    type Error;

    /// One field of the record: its key, and a [`Reader`] of its shape.
    /// Read the shape with any [`Visitor`].
    ///
    /// # Errors
    ///
    /// Returns the visitor's error when it refuses the field.
    fn entry<READER: Reader<LEAF>>(self, key: &str, field: READER) -> Result<Self, Self::Error>;
}

/// A stored type that names its [`Visitor`], and the type of the output
/// that it is built from.
///
/// A stored type is the form a program writes, such as a row of a
/// database. The crate of the stored type implements this trait.
/// [`Reader::transcode`] uses it: in the example below,
/// `email.transcode::<EmailRow>()` reads the output with the visitor of
/// `EmailRow`. A developer calls `transcode` in place of `read`, and names
/// no visitor.
///
/// The impl names the type of the output, `OUTPUT`, such as one encrypted
/// email with exactly one equality term. So an output of another type does
/// not compile at the call of `transcode`. Each of these is another type:
///
/// - an output with other terms, or with the same terms in another order;
/// - an output whose ciphertext has another type, such as the ciphertext of
///   a number in place of the ciphertext of an email.
///
/// The visitor still refuses, when the code runs, what the type of the
/// output cannot rule out.
///
/// A `Vec` of a stored type has this trait for a `Vec` of its outputs. The
/// visitor of the `Vec` reads a sequence only. The visitor of the stored
/// type builds each element, in the order of the sequence. The first
/// element that it refuses is the error of the whole `Vec`. Nothing checks
/// the order or the length of the sequence.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, HList, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, Reader, Term,
///     Transcode, UnsupportedShape, Visitor,
/// };
///
/// struct EqualityTerm(Vec<u8>);
///
/// impl Term for EqualityTerm {}
///
/// /// The leaf: the sealed bytes of one value.
/// struct Sealed(&'static str);
///
/// /// The ciphertext of an email: a leaf whose plaintext is text.
/// struct SealedEmail(Sealed);
///
/// impl IntoLeaf for SealedEmail {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self.0
///     }
/// }
///
/// /// A stored email: its sealed leaf and the bytes of its equality term.
/// #[derive(Debug, PartialEq)]
/// struct EmailRow(&'static str, Vec<u8>);
///
/// /// An email row is built from one email with one equality term.
/// impl Transcode<Sealed, Encrypted<SealedEmail, HList![EqualityTerm]>> for EmailRow {
///     type Visitor = RowVisitor;
///
///     fn visitor() -> RowVisitor {
///         RowVisitor
///     }
/// }
///
/// struct RowVisitor;
///
/// impl Visitor<Sealed> for RowVisitor {
///     type Value = EmailRow;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<EmailRow, UnsupportedShape> {
///         reader.read_outputs(Parts(None, Vec::new()))?.into_row()
///     }
/// }
///
/// struct Parts(Option<&'static str>, Vec<u8>);
///
/// impl Parts {
///     fn into_row(self) -> Result<EmailRow, UnsupportedShape> {
///         Ok(EmailRow(self.0.ok_or(UnsupportedShape)?, self.1))
///     }
/// }
///
/// impl OutputVisitor<Sealed> for Parts {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
///         Ok(Parts(Some(ciphertext.0), self.1))
///     }
///     fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<TERM: Term>(self, term: TERM) -> Result<Self, UnsupportedShape> {
///         let term = term.downcast::<EqualityTerm>().map_err(|_| UnsupportedShape)?;
///         Ok(Parts(self.0, term.0))
///     }
/// }
///
/// let email: Encrypted<SealedEmail, HList![EqualityTerm]> = Encrypted::from_parts(
///     SealedEmail(Sealed("ada")),
///     Path::empty(),
///     list![EqualityTerm(vec![7])],
///     list![],
/// );
/// assert_eq!(email.transcode::<EmailRow>(), Ok(EmailRow("ada", vec![7])), "the row should be built");
///
/// let email = |sealed| -> Encrypted<SealedEmail, HList![EqualityTerm]> {
///     Encrypted::from_parts(SealedEmail(Sealed(sealed)), Path::empty(), list![EqualityTerm(vec![7])], list![])
/// };
/// assert_eq!(
///     vec![email("ada"), email("grace")].transcode::<Vec<EmailRow>>(),
///     Ok(vec![EmailRow("ada", vec![7]), EmailRow("grace", vec![7])]),
///     "each row should be built, in order"
/// );
/// ```
///
/// An email with no equality term does not compile:
///
/// ```compile_fail,E0277
/// # use recipher_aead::output::{list, Encrypted, HList, IntoLeaf, Path, Reader, Transcode, UnsupportedShape, Visitor};
/// # struct Sealed;
/// # struct SealedEmail(Sealed);
/// # impl IntoLeaf for SealedEmail {
/// #     type Leaf = Sealed;
/// #     fn into_leaf(self) -> Sealed { self.0 }
/// # }
/// # struct EmailRow;
/// # struct RowVisitor;
/// # impl Visitor<Sealed> for RowVisitor {
/// #     type Value = EmailRow;
/// #     type Error = UnsupportedShape;
/// # }
/// # struct EqualityTerm;
/// # impl Transcode<Sealed, Encrypted<SealedEmail, HList![EqualityTerm]>> for EmailRow {
/// #     type Visitor = RowVisitor;
/// #     fn visitor() -> RowVisitor { RowVisitor }
/// # }
/// let email: Encrypted<SealedEmail> =
///     Encrypted::from_parts(SealedEmail(Sealed), Path::empty(), list![], list![]);
/// let _ = email.transcode::<EmailRow>();
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not built from the output `{OUTPUT}`",
    label = "`{Self}` is not built from this output",
    note = "a stored type names the outputs that it is built from: the type of the ciphertext, and the terms in the order of its keys"
)]
pub trait Transcode<LEAF, OUTPUT>: Sized {
    /// The visitor that builds this stored value.
    type Visitor: Visitor<LEAF, Value = Self>;

    /// A new visitor for one output.
    fn visitor() -> Self::Visitor;
}

/// A stored type that gives back the output it was built from.
///
/// [`Transcode`] builds a stored type from an output. `IntoOutput` goes the
/// other way. A program reads a stored row, turns it back into the typed
/// output with `into_output`, and decrypts that output with its
/// declaration. In `stack-encrypt` that is `decrypt_typed`.
///
/// The derive `EncryptTarget` of `stack-encrypt-derive` implements it for a
/// stored struct, for each plaintext that the struct names. A developer
/// can also implement it by hand, as below. A caller calls it
/// before decryption, and names the output as the type of the result.
///
/// `OUTPUT` is the type of the output, such as one email with one
/// equality term. A stored type that is built from many outputs gives back
/// each of them, one impl for each.
///
/// `into_output` reads only what is stored, and requests no key. A stored
/// value that is not a value of the output, such as bytes of the wrong
/// length, is refused with [`IntoOutput::Error`].
///
/// A `Vec` of a stored type has this trait for a `Vec` of its outputs. It
/// gives back the output of each element, in order. The first element that
/// is refused gives the error of the whole `Vec`.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, IntoLeaf, IntoOutput, Path, Term};
///
/// #[derive(Debug, PartialEq)]
/// struct EqualityTerm(Vec<u8>);
///
/// impl Term for EqualityTerm {}
///
/// /// The ciphertext of an email: the sealed bytes of text.
/// #[derive(Debug, PartialEq)]
/// struct SealedEmail(Vec<u8>);
///
/// impl IntoLeaf for SealedEmail {
///     type Leaf = Vec<u8>;
///
///     fn into_leaf(self) -> Vec<u8> {
///         self.0
///     }
/// }
///
/// /// A stored email: its sealed bytes and the bytes of its equality term.
/// struct EmailRow {
///     sealed: Vec<u8>,
///     term: Vec<u8>,
/// }
///
/// /// Why a stored email is not an email.
/// #[derive(Debug, PartialEq)]
/// struct NotAnEmail;
///
/// impl IntoOutput<Encrypted<SealedEmail, HList![EqualityTerm]>> for EmailRow {
///     type Error = NotAnEmail;
///
///     fn into_output(self) -> Result<Encrypted<SealedEmail, HList![EqualityTerm]>, NotAnEmail> {
///         // An equality term is 32 bytes.
///         if self.term.len() != 32 {
///             return Err(NotAnEmail);
///         }
///         Ok(Encrypted::from_parts(SealedEmail(self.sealed), Path::empty(), list![EqualityTerm(self.term)], list![]))
///     }
/// }
///
/// let row = EmailRow { sealed: vec![1, 2, 3], term: vec![7; 32] };
/// let output: Encrypted<SealedEmail, HList![EqualityTerm]> = row.into_output()?;
/// let (ciphertext, _, terms, _) = output.into_parts();
/// assert_eq!(ciphertext, SealedEmail(vec![1, 2, 3]), "the sealed bytes should come back");
/// assert_eq!(terms, list![EqualityTerm(vec![7; 32])], "the term should come back");
///
/// let short = EmailRow { sealed: vec![1, 2, 3], term: vec![7; 4] };
/// let refused: Result<Encrypted<SealedEmail, HList![EqualityTerm]>, NotAnEmail> = short.into_output();
/// assert_eq!(refused.err(), Some(NotAnEmail), "a term of 4 bytes should be refused");
///
/// let rows = vec![EmailRow { sealed: vec![1], term: vec![7; 32] }, EmailRow { sealed: vec![2], term: vec![7; 32] }];
/// let outputs: Vec<Encrypted<SealedEmail, HList![EqualityTerm]>> = rows.into_output()?;
/// let sealed: Vec<SealedEmail> = outputs.into_iter().map(|output| output.into_parts().0).collect();
/// assert_eq!(sealed, [SealedEmail(vec![1]), SealedEmail(vec![2])], "each output should come back, in order");
/// # Ok::<(), NotAnEmail>(())
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not give back the output `{OUTPUT}`",
    label = "`{Self}` does not give back this output",
    note = "a stored type gives back the outputs that it is built from: the type of the ciphertext, the terms in the order of their keys, and the labels"
)]
pub trait IntoOutput<OUTPUT>: Sized {
    /// Why the stored value is not a value of `OUTPUT`.
    type Error;

    /// The output that this stored value was built from.
    ///
    /// # Errors
    ///
    /// The error of the stored type when a stored encrypted component is
    /// not a component of `OUTPUT`, such as a sealed value of another
    /// length.
    fn into_output(self) -> Result<OUTPUT, Self::Error>;
}

/// A `Vec` of a stored type is built from a `Vec` of its outputs, one
/// element at a time, by the visitor of the stored type.
impl<LEAF, OUTPUT, STORED> Transcode<LEAF, Vec<OUTPUT>> for Vec<STORED>
where
    STORED: Transcode<LEAF, OUTPUT>,
{
    type Visitor = VecVisitor<STORED, OUTPUT>;

    fn visitor() -> Self::Visitor {
        VecVisitor(PhantomData)
    }
}

/// The visitor of a `Vec` of the stored type `STORED`, built from a `Vec`
/// of the outputs `OUTPUT`.
///
/// The visitor reads a sequence only, and refuses every other shape with
/// [`UnsupportedShape`]. The visitor of `STORED` reads each element. The
/// [`Transcode`] impl of `Vec` names the type, so the type is `pub`. Its
/// module is private, so no caller can name it.
#[doc(hidden)]
pub struct VecVisitor<STORED, OUTPUT>(PhantomData<fn() -> (STORED, OUTPUT)>);

impl<LEAF, OUTPUT, STORED> Visitor<LEAF> for VecVisitor<STORED, OUTPUT>
where
    STORED: Transcode<LEAF, OUTPUT>,
{
    type Value = Vec<STORED>;
    type Error = <STORED::Visitor as Visitor<LEAF>>::Error;

    fn sequence<READER: SequenceReader<LEAF>>(
        self,
        mut elements: READER,
    ) -> Result<Vec<STORED>, Self::Error> {
        let mut stored = Vec::new();
        while let Some(element) = elements.next() {
            stored.push(element.read(STORED::visitor())?);
        }
        Ok(stored)
    }
}

/// A `Vec` of a stored type gives back the output of each element, in
/// order.
impl<OUTPUT, STORED> IntoOutput<Vec<OUTPUT>> for Vec<STORED>
where
    STORED: IntoOutput<OUTPUT>,
{
    type Error = STORED::Error;

    fn into_output(self) -> Result<Vec<OUTPUT>, STORED::Error> {
        self.into_iter().map(STORED::into_output).collect()
    }
}
