//! The output of encryption as types, and the visitor that reads it.
//!
//! Encryption returns an output: a sealed value, with its terms and its
//! labels. A term is bytes that an index derives from the value, so that a
//! query can find it. A label is a part of the context that is stored in
//! the clear, such as a tenant. In this module each one has its own type.
//!
//! - [`Encrypted`] is one sealed value, with its labelled path segments, its
//!   terms, and its labels. Each term and each label is its own type: a
//!   [`Term`] or a [`Label`]. This crate names no kind of either.
//! - A sequence is a `Vec`. A record is a [`Map`] of [`Entry`] values, one
//!   for each field. They nest to any depth.
//! - [`Under`] is what a declaration states on a record or a sequence: its
//!   labels, and its labelled path segments. An `Under` stores them once,
//!   and its place is around the record or the sequence. No value inside
//!   has a copy.
//!
//! The lists of terms and labels are [`HList!`] types when they are known
//! as the code is compiled. A caller reads one item by its type, as
//! [`Encrypted::label`] does. A list that is filled when the code runs is a
//! `Vec` of an [`AnyTerm`] or [`AnyLabel`] type.
//!
//! A [`Visitor`] reads an output and builds a stored value from it. It is
//! given each value whole: its sealed leaf, its full labelled path, each
//! label, and each term. The labels and the path from outside the value come
//! first, outermost first, and then its own. A visitor cannot tell where a
//! label is stored. It reads a list of types and a `Vec` with the same
//! calls.
//!
//! A visitor is given each term with a generic type. A visitor that stores
//! a kind it names gets the real type with [`Term::downcast`]. A visitor
//! that names no kind writes each term as its key and its bytes, as the
//! example below does.
//!
//! Only the sealed leaf is authenticated. The terms, the labels, the path,
//! and the keys of a record are stored in the clear, and nothing here
//! authenticates them.
//!
//! ```
//! use recipher_aead::output::{
//!     list, Encrypted, HList, Label, OutputVisitor, OutputsReader, Reader,
//!     SequenceReader, Term, Under, UnsupportedShape, Visitor,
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
//! impl Term for EqualityTerm {
//!     const KEY: &'static str = "eq";
//!
//!     fn into_bytes(self) -> Vec<u8> {
//!         self.0
//!     }
//! }
//!
//! /// The sealed leaf, as a cipher writes it.
//! struct Sealed(&'static str);
//!
//! /// The column of each row, as one line of text.
//! struct Column;
//!
//! impl Visitor<Sealed> for Column {
//!     type Value = Vec<String>;
//!     type Error = UnsupportedShape;
//!
//!     fn encrypted<R: OutputsReader<Sealed>>(self, outputs: R) -> Result<Vec<String>, UnsupportedShape> {
//!         Ok(vec![outputs.read_outputs(Line(String::new()))?.0])
//!     }
//!
//!     fn sequence<R: SequenceReader<Sealed>>(self, mut rows: R) -> Result<Vec<String>, UnsupportedShape> {
//!         let mut lines = Vec::new();
//!         while let Some(row) = rows.next() {
//!             lines.extend(row.read(Column)?);
//!         }
//!         Ok(lines)
//!     }
//! }
//!
//! struct Line(String);
//!
//! impl OutputVisitor<Sealed> for Line {
//!     type Error = UnsupportedShape;
//!
//!     fn sealed(mut self, sealed: Sealed) -> Result<Self, UnsupportedShape> {
//!         self.0.push_str(sealed.0);
//!         Ok(self)
//!     }
//!     fn path(mut self, segments: Vec<String>) -> Result<Self, UnsupportedShape> {
//!         self.0.push_str(&format!(" at {}", segments.join(".")));
//!         Ok(self)
//!     }
//!     fn label<L: Label>(mut self, label: &L) -> Result<Self, UnsupportedShape> {
//!         let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
//!         self.0.push_str(&format!(" {}={value}", L::KEY));
//!         Ok(self)
//!     }
//!     fn term<T: Term>(mut self, term: T) -> Result<Self, UnsupportedShape> {
//!         self.0.push_str(&format!(" {}={:?}", T::KEY, term.into_bytes()));
//!         Ok(self)
//!     }
//! }
//!
//! // Two rows of the `users` table, for one tenant. The tenant and `users`
//! // are stated once, on the sequence. Each email has its own segment and
//! // its own term.
//! type Email = Encrypted<Sealed, HList![EqualityTerm], HList![]>;
//! let email = |sealed, term| -> Email {
//!     Encrypted::from_parts(Sealed(sealed), vec!["email".to_owned()], list![EqualityTerm(term)], list![])
//! };
//! let rows: Under<HList![TenantId], Vec<Email>> = Under::new(
//!     vec!["users".to_owned()],
//!     list![TenantId(42)],
//!     vec![email("ada", vec![1]), email("grace", vec![2])],
//! );
//!
//! // The visitor is given the tenant and `users` with each email.
//! assert_eq!(
//!     rows.read(Column),
//!     Ok(vec![
//!         "ada at users.email tenant_id=42 eq=[1]".to_owned(),
//!         "grace at users.email tenant_id=42 eq=[2]".to_owned(),
//!     ]),
//!     "each email should have the tenant and the full path",
//! );
//! ```

mod hlist;
mod kind;
mod read;
mod shape;
mod visitor;

#[cfg(test)]
mod tests;

pub use hlist::{Concat, Get, HCons, HNil};
pub use kind::{AnyLabel, AnyTerm, Label, LabelList, Term, TermList};
pub use shape::{Encrypted, Entry, Map, Under};
pub use visitor::{
    EntryVisitor, MapReader, OutputVisitor, OutputsReader, Reader, SequenceReader,
    UnsupportedShape, Visitor,
};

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
