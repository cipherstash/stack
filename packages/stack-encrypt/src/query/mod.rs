//! The query of a field of a stored record, and the query struct that it
//! encrypts into.
//!
//! A query struct is the operand of a query, such as the value that SQL
//! compares a column with. It stores the terms of the query, and may store
//! its path. It has no sealed value and no label, because a query is never
//! decrypted. `#[derive(QueryTarget)]` writes its code.
//!
//! - [`FieldQuery`] is the query of one field for one operator.
//!   [`FieldReference::query`](crate::output::stored::FieldReference::query)
//!   returns it.
//! - [`Satisfies`] names the query struct of an operator on a stored type.
//! - [`DeclaredQuery`] states the declaration of the query that builds a
//!   query struct, for each plaintext of the query.
//!
//! A query struct is optional. A program that needs the terms alone calls
//! `field.query::<OP>().encrypt(value, &keyset).typed()`. That call returns
//! an [`EncryptedQuery`](crate::output::EncryptedQuery).
//!
//! [`crate::FieldQuery`] is another type. It is the field query of the
//! older interface.

mod field_query;
mod field_types;

pub use field_query::FieldQuery;
#[doc(hidden)]
pub use field_types::{check_query_field, QueryKind, QueryTermList};

use crate::encrypt::{Declaration, DeclaredOutput, Encrypts};
use crate::output::HNil;

/// A stored type with `OPERAND` as the query struct of the operator `OP`.
///
/// The impl states a pair and nothing else, as `PartialEq<str> for String`
/// does. A column of EQL's `TextEq` is compared with `=` through a
/// `TextEqQuery`. So `TextEq` has `Satisfies<op::Eq, TextEqQuery>`. How the
/// query struct is built is its own [`DeclaredQuery`] impl.
///
/// A call of [`encrypt_with`](crate::KeysetCipher::encrypt_with) with the
/// query of a field reads the stored type of the field. The compiler then
/// finds the query struct from the one impl of this trait for that type
/// and operator. So the call needs no type on the `let`. A stored type
/// with two query structs for one operator needs the type on each `let`.
///
/// The query struct states the plaintext of its query ([`DeclaredQuery`]).
/// The value given to the call picks that impl.
///
/// `#[derive(QueryTarget)]` on the query struct writes this impl for each
/// pair of `#[stash(satisfies(OP = Stored))]`.
pub trait Satisfies<OP, OPERAND> {}

/// The declaration of the query that builds this query struct from a
/// `PLAINTEXT`, with the declaration `FIELD` of a field, for the operator
/// `OP`.
///
/// A stored struct states its declaration with
/// [`Declared`](crate::output::stored::Declared). A query struct
/// has no path of its own, so it takes the declaration of the field that
/// it queries. The query has the path and the partition of the field.
///
/// `PLAINTEXT` is the plaintext of the query, and not of the field. A
/// query of an email takes a `String`. A query of `op::Between` on an age
/// takes a pair of two bounds, `(u32, u32)`. The query struct has one impl
/// for each plaintext that it is encrypted from.
///
/// [`encrypt_with`](crate::KeysetCipher::encrypt_with) picks the impl
/// from the value that it is given. A borrow picks the impl of its owned
/// type, as a field reference's query takes it
/// ([`QueryInput`](crate::field_reference::QueryInput)). So a `&str`
/// picks the impl for a `String`.
///
/// The declaration chooses the terms that the query derives. It encrypts
/// a `PLAINTEXT`. A query struct with one term field takes the query of
/// the field for `OP`: `field.query::<OP>()`. The output of the
/// declaration is an [`EncryptedQuery`](crate::output::EncryptedQuery).
/// The struct is built from that output with its
/// [`Transcode`](crate::output::Transcode) impl, with
/// the leaf [`NoCiphertext`](crate::output::NoCiphertext).
///
/// `#[derive(QueryTarget)]` writes this impl for each operator of
/// `#[stash(satisfies(..))]` and each `#[stash(plaintext = ..)]`, and the
/// `Transcode` impl.
pub trait DeclaredQuery<FIELD, OP, PLAINTEXT>: Sized {
    /// The declaration of the query that builds this struct.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil> + Encrypts<PLAINTEXT>;

    /// The declaration of the query of `field` that builds this struct.
    fn declaration(field: FIELD) -> Self::Declaration;
}
