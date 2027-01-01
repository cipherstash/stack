//! What a query struct needs from the type of each of its fields.
//!
//! A query struct is the operand of a query, such as the value that SQL
//! compares a column with. It stores the terms of the query, and may store
//! its path. It has no sealed value and no label: a query is never
//! decrypted.
//! `#[derive(QueryTarget)]` writes its visitor and its `Transcode` impl.
//!
//! The type of each field says which component of the query output it
//! stores, as it does for a stored struct. A query struct states each
//! plaintext of its query with `#[stash(plaintext = ..)]`. So the field
//! type implements [`EncryptedFrom<PLAINTEXT>`](EncryptedFrom) for each
//! one. The derive reads the component of the field from that impl.
//!
//! The field types of a stored struct implement it already, with one
//! exception. The query of a range takes a pair of two values, `(T, T)`.
//! So each order term over `T` implements `EncryptedFrom<(T, T)>` here.

use crate::__private::PrivateTrait;
use crate::index::{OpeTerm, OreBlockTerm, OreTerm, RangeQuery};
use crate::output::{HCons, HNil};
use crate::Orderable;

use super::components::{ComponentsSoFar, FromStored, KindOf, NothingKind, PathKind, TermKind};
use super::EncryptedFrom;

macro_rules! order_terms_store_a_range {
    ($($term:ident),*) => {$(
        /// An order term is stored as it is, as a bound of a range of its
        /// own plaintext. The query of a range takes a pair of two values
        /// of `T`, and the query struct has one term field for each.
        impl<T> EncryptedFrom<(T, T)> for $term<T>
        where
            T: Orderable + 'static,
        {
            type Component = Self;
            type Error = core::convert::Infallible;

            fn from_component(term: Self) -> Result<Self, core::convert::Infallible> {
                Ok(term)
            }

            fn try_into_component(self) -> Result<Self, core::convert::Infallible> {
                Ok(self)
            }
        }
    )*};
}

order_terms_store_a_range!(OreTerm, OpeTerm, OreBlockTerm);

/// The kind of a component that a query struct stores: the path, a term,
/// or nothing.
///
/// `#[derive(QueryTarget)]` checks the kind of each field with it. So a
/// field for the sealed value or for a label does not compile, and the
/// error points at that field.
#[diagnostic::on_unimplemented(
    message = "a query struct stores no sealed value and no label",
    label = "this field stores the sealed value or a label",
    note = "a query is never decrypted, so its output has no sealed value and no label",
    note = "a field of a query struct stores a term, as `EqualityTerm` does, or the path, as `Path` does. A version field takes `#[stash(default = Self::VERSION)]`"
)]
pub trait QueryKind: PrivateTrait<FromStored> {}

impl QueryKind for PathKind {}

impl QueryKind for TermKind {}

impl QueryKind for NothingKind {}

/// The check of one field of a query struct, for the plaintext
/// `PLAINTEXT` of its query. Its type stores the path of a query output, a
/// term, or nothing.
///
/// `#[derive(QueryTarget)]` names it once for each field and each
/// plaintext. So the error of a field that does not fit points at the
/// field.
pub fn check_query_field<FIELD, PLAINTEXT>()
where
    FIELD: EncryptedFrom<PLAINTEXT>,
    KindOf<FIELD, PLAINTEXT>: QueryKind,
{
}

/// The terms of the output that a query struct is built from. `Self` is
/// the components of the fields of the struct that are not bounds of a
/// range.
///
/// `RANGE` is `()` for a query of one term. The struct then has one field
/// for the term. `RANGE` is `RangeQuery<TERM>` for a range. The two bounds
/// are fields of their own, and no other field stores a term.
///
/// In both forms the struct may have one field for the path. A struct with
/// no path field drops the path of the output.
///
/// `#[derive(QueryTarget)]` names it in the `Transcode` impl of the
/// struct. So a struct with no term, or with two terms, does not compile
/// there.
#[diagnostic::on_unimplemented(
    message = "a query struct stores the term of its query, and may store the path",
    label = "the fields of this struct do not store one term",
    note = "the type of each field says what it stores: a term such as `EqualityTerm` the term, and `Path` the path",
    note = "a query of one operator derives one term. A range query marks its two term fields `#[stash(low)]` and `#[stash(high)]`, and no other field stores a term"
)]
pub trait QueryTermList<RANGE>: PrivateTrait<FromStored> {
    /// The list of the terms of the query output.
    type Terms;
}

/// A query of one term: the struct has a field for its term. `PATH` is
/// `Path` for a struct with a path field, and `Missing` for one without.
impl<CIPHERTEXT, PATH, TERM, LABELS> QueryTermList<()>
    for ComponentsSoFar<CIPHERTEXT, PATH, HCons<TERM, HNil>, LABELS>
{
    type Terms = HCons<TERM, HNil>;
}

/// A range: the struct has a field for each bound, and no other term.
impl<CIPHERTEXT, PATH, TERM, LABELS> QueryTermList<RangeQuery<TERM>>
    for ComponentsSoFar<CIPHERTEXT, PATH, HNil, LABELS>
{
    type Terms = HCons<RangeQuery<TERM>, HNil>;
}
