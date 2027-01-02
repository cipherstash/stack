//! The output of encryption as types, and the visitor traits that read it.
//!
//! # What an output is
//!
//! An output is what the engine returns when it encrypts one declaration.
//! The output of a `users` row is a record. Its `email` field is a sealed
//! email, with an equality term and the label `tenant_id=42`.
//!
//! An output is made of these shapes, nested to any depth:
//!
//! - [`Encrypted`] is one *encrypted value*: one ciphertext, with its
//!   labelled path, its terms, and its labels. These four are its *parts*.
//! - A sequence is a `Vec` of shapes, such as the rows of a table.
//! - A record is a [`Map`] of [`Entry`] values, one for each field.
//! - [`UnderContext`] is a record or a sequence with the context that the
//!   declaration states on it once: labels and labelled path segments. No
//!   value inside has a copy of that context.
//! - [`Passthrough`] is a value in the clear, as its own type, such as the
//!   `id` of a record. It is not encrypted.
//!
//! An encrypted value can have no ciphertext of its own. Its ciphertext is
//! then [`NoCiphertext`]. An index that stores the whole value in its term
//! gives such a value, as a JSON document stored as a tree does.
//!
//! A query has an output of its own: [`EncryptedQuery`], a path and a list
//! of terms. It has no ciphertext and no label. Its leaf is
//! [`NoCiphertext`].
//!
//! A [`Tree`] states the same shapes as variants, for an output whose shape
//! is read when the code runs. It states a value in the clear as its frame.
//!
//! The ciphertext of an encrypted value is its sealed *leaf*: the bytes that
//! the cipher wrote for one plaintext. A typed output also records the type
//! of that plaintext in the type of its ciphertext, such as a sealed
//! `String` for an email. The compiler then checks a stored type against
//! the declaration.
//!
//! A visitor is given the leaf, without the type of its plaintext. So one
//! visitor reads every field of a record, whatever the type of each
//! plaintext. [`IntoLeaf`] says how a ciphertext gives its leaf.
//!
//! A *term* is what an index gives for a plaintext, so that a query can
//! find the row. A term can have sealed parts. A *label* is a part of the encryption context that is
//! stored in the clear, such as a tenant. The *path* is the labelled
//! segments that the declaration states, such as `users` and `email`. Each
//! kind of term and each kind of label is its own type: a [`Term`] or a
//! [`Label`]. This crate names no kind of either.
//!
//! # Who makes an output, and who reads it
//!
//! The engine that encrypts a declaration makes the output. A program that
//! stores it reads it with a visitor. The visitor builds the stored form,
//! such as an EQL value for each column, or a whole row. Decryption starts
//! from the stored form and does not read an output.
//!
//! A developer implements the visitor traits:
//!
//! | Trait | Implement it to | It is given |
//! |---|---|---|
//! | [`Visitor`] | build the stored form of a whole output | each shape: an encrypted value, a sequence, a record, or a value in the clear |
//! | [`OutputVisitor`] | build the stored form of one encrypted value | the parts of that value: the leaf of its ciphertext, its path, its labels, and its terms |
//! | [`EntryVisitor`] | read the fields of one record | each field: its key and its shape |
//!
//! A stored type implements `Visitor`. Its [`Visitor::encrypted`] method
//! reads one encrypted value with an `OutputVisitor`. A stored type of one
//! encrypted value, such as an EQL `TextEq` value, needs both traits.
//!
//! Each trait takes the type of the leaf as its parameter, `LEAF`. A
//! visitor can name one leaf type, or be generic over every leaf type.
//!
//! This crate implements the reader traits, and a developer calls them:
//! [`Reader`], [`OutputsReader`], [`SequenceReader`], and [`MapReader`].
//!
//! # What a visitor is given
//!
//! The `OutputVisitor` of an encrypted value is given each part whole: the
//! leaf of its ciphertext, its full path, each label, and each term. The
//! labels and the path segments of each enclosing `UnderContext` come
//! first, outermost first, and then the value's own. So a visitor cannot tell where a label
//! is stored.
//!
//! The lists of terms and labels are [`HList!`] types when they are known
//! as the code is compiled. A caller reads one item by its type, as
//! [`Encrypted::label`] does. A list that is filled when the code runs is a
//! `Vec` of a [`MaybeTerm`] or [`AnyLabel`] type. A visitor reads both with
//! the same calls.
//!
//! A visitor is given each term with a generic type. The visitor gets the
//! real type with [`Term::downcast`], to the kind that it stores, as the
//! example below does. A term has no bytes method. So a visitor stores only
//! the kinds that it names.
//!
//! A stored type that implements [`Transcode`] names its visitor, and the
//! type of the output it is built from: `output.transcode::<T>()`. A
//! stored type that implements [`IntoOutput`] gives that output back, for
//! decryption. A label that a visitor stored is read back with
//! [`DeserializeLabel`].
//!
//! The labels, the path, and the keys of a record are stored in the clear,
//! and nothing here authenticates them. The ciphertext is authenticated. A
//! term is not authenticated here. A term can have sealed parts of its
//! own, and the engine that made the term authenticates those parts.
//!
//! # Example
//!
//! ```
//! use recipher_aead::output::{
//!     list, Encrypted, HList, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, PathSegment,
//!     Reader, SequenceReader, Term, UnderContext, UnsupportedShape, Visitor,
//! };
//!
//! /// A kind of label: the tenant of a row.
//! struct TenantId(u64);
//!
//! impl Label for TenantId {
//!     const KEY: &'static str = "tenant_id";
//!     type Value = u64;
//!
//!     fn value(&self) -> &u64 {
//!         &self.0
//!     }
//! }
//!
//! /// A kind of term: the bytes that an equality index derives.
//! struct EqualityTerm(Vec<u8>);
//!
//! impl Term for EqualityTerm {}
//!
//! /// The leaf: the sealed bytes of one value, as a cipher writes them.
//! struct Sealed(&'static str);
//!
//! /// The ciphertext of an email: a leaf whose plaintext is text.
//! struct SealedEmail(Sealed);
//!
//! impl IntoLeaf for SealedEmail {
//!     type Leaf = Sealed;
//!
//!     fn into_leaf(self) -> Sealed {
//!         self.0
//!     }
//! }
//!
//! /// The stored form: one line of text for each row.
//! struct Column;
//!
//! impl Visitor<Sealed> for Column {
//!     type Value = Vec<String>;
//!     type Error = UnsupportedShape;
//!
//!     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<Vec<String>, UnsupportedShape> {
//!         Ok(vec![reader.read_outputs(Line(String::new()))?.0])
//!     }
//!
//!     fn sequence<READER: SequenceReader<Sealed>>(self, mut rows: READER) -> Result<Vec<String>, UnsupportedShape> {
//!         let mut lines = Vec::new();
//!         while let Some(row) = rows.next() {
//!             lines.extend(row.read(Column)?);
//!         }
//!         Ok(lines)
//!     }
//! }
//!
//! /// The line of one encrypted value.
//! struct Line(String);
//!
//! impl OutputVisitor<Sealed> for Line {
//!     type Error = UnsupportedShape;
//!
//!     fn ciphertext(mut self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
//!         self.0.push_str(ciphertext.0);
//!         Ok(self)
//!     }
//!     fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
//!         let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
//!         self.0.push_str(&format!(" at {}", segments.join(".")));
//!         Ok(self)
//!     }
//!     fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
//!         let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
//!         self.0.push_str(&format!(" {}={value}", LABEL::KEY));
//!         Ok(self)
//!     }
//!     fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
//!         // The column stores an equality term, and no other kind.
//!         let equality = term.downcast::<EqualityTerm>().map_err(|_| UnsupportedShape)?;
//!         self.0.push_str(&format!(" eq={:?}", equality.0));
//!         Ok(self)
//!     }
//! }
//!
//! const USERS: PathSegment = PathSegment::from_static("users");
//! const EMAIL: PathSegment = PathSegment::from_static("email");
//!
//! // Two rows of the `users` table, for one tenant. The tenant and `users`
//! // are stated once, on the sequence. Each email has its own segment and
//! // its own term.
//! type Email = Encrypted<SealedEmail, HList![EqualityTerm], HList![]>;
//! let email = |ciphertext, term| -> Email {
//!     let ciphertext = SealedEmail(Sealed(ciphertext));
//!     Encrypted::from_parts(ciphertext, Path::from_segments(vec![EMAIL]), list![EqualityTerm(term)], list![])
//! };
//! let rows: UnderContext<HList![TenantId], Vec<Email>> = UnderContext::new(
//!     Path::from_segments(vec![USERS]),
//!     list![TenantId(42)],
//!     vec![email("ada", vec![1]), email("grace", vec![2])],
//! );
//!
//! // The visitor of each email is given its leaf, the tenant, and `users`.
//! assert_eq!(
//!     rows.read(Column),
//!     Ok(vec![
//!         "ada at users.email tenant_id=42 eq=[1]".to_owned(),
//!         "grace at users.email tenant_id=42 eq=[2]".to_owned(),
//!     ]),
//!     "each email should have the tenant and the full path",
//! );
//! ```
//!
//! # Modules
//!
//! Every item is public at `recipher_aead::output`. The modules that contain
//! them are private:
//!
//! - `shape`: `Encrypted`, `IntoLeaf`, `UnderContext`, `Map`, and `Entry`;
//! - `ciphertext`: `Ciphertext`, `CiphertextOfKind`, `NoCiphertext`, and
//!   `SealedLeaf`;
//! - `path`: `Path`, `PathSegment`, `SegmentError`, and `PathError`;
//! - `term`: `Term`, `TermList`, and `MaybeTerm`;
//! - `label`: `Label`, `LabelList`, `AnyLabel`, and `DeserializeLabel`;
//! - `query`: `EncryptedQuery`, with the reader of an `EncryptedQuery`;
//! - `tree`: `Tree`;
//! - `visitor`: `Visitor`, `OutputVisitor`, `EntryVisitor`, `Transcode`,
//!   `IntoOutput`, and `UnsupportedShape`;
//! - `read`: `Reader`, `OutputsReader`, `SequenceReader`, and `MapReader`,
//!   with their impls in `read::context`, and the impls for a `Tree` in
//!   `read::context::tree`;
//! - `hlist`: `HNil`, `HCons`, `Concat`, `Push`, `Get`, and the two list
//!   macros.

mod ciphertext;
mod hlist;
mod label;
mod path;
mod query;
mod read;
mod shape;
mod term;
mod tree;
mod visitor;

#[cfg(test)]
mod tests;

pub use ciphertext::{Ciphertext, CiphertextOfKind, NoCiphertext, SealedLeaf};
pub use hlist::{Concat, Get, HCons, HNil, Push};
pub use label::{AnyLabel, DeserializeLabel, Label, LabelList};
pub use path::{Path, PathError, PathSegment, SegmentError};
pub use query::EncryptedQuery;
pub use read::{MapReader, OutputsReader, Reader, SequenceReader};
pub use shape::{Encrypted, Entry, IntoLeaf, Map, Passthrough, UnderContext};
pub use term::{MaybeTerm, Term, TermList};
pub use tree::Tree;
pub use visitor::{EntryVisitor, IntoOutput, OutputVisitor, Transcode, UnsupportedShape, Visitor};

/// The type of a list: `HList![A, B]` is `HCons<A, HCons<B, HNil>>`.
///
/// ```
/// use recipher_aead::output::{HCons, HList, HNil};
///
/// let items: HList![u64, &str] = HCons(7, HCons("seven", HNil));
/// # let _ = items;
/// ```
#[doc(inline)]
pub use crate::__recipher_aead_output_list_type as HList;

/// The value of a list: `list![a, b]` is `HCons(a, HCons(b, HNil))`.
///
/// ```
/// use recipher_aead::output::{list, HCons, HNil};
///
/// assert_eq!(list![7, "seven"], HCons(7, HCons("seven", HNil)), "the macro should write the cells");
/// ```
#[doc(inline)]
pub use crate::__recipher_aead_output_list_value as list;
