//! SPIKE, not for merging. The query half of a declaration.
//!
//! A query sends the term that an index stores, so that the database can
//! compare the two. A declaration already says which index a field has and
//! which context the field's term is derived under. [`Answers`] reads the
//! query from it: the declaration of the term that one operator sends.
//!
//! So one declaration of a field serves three calls. It seals the field,
//! it opens the field ([`Open`](super::Open)), and it gives the query
//! term for an operator the field's index answers.
//!
//! Whether a field answers an operator is checked by the compiler.
//! `ciphertext().query::<Eq, _>()` does not compile, because a ciphertext
//! has no index. Two indexes that both answer one operator do not compile
//! either: the compiler cannot tell which one the query means.

use std::marker::PhantomData;

use super::{Accepting, Convert, Declaration, Entry, EqualityOf, Fields, Under, UnderField, Zip};
use crate::op;
use crate::target::CallerContext;
use stack_kms::MaybeSend;

/// Where in a declaration the index that answers is. The compiler works
/// this out. A caller writes `_`.
pub(crate) struct Here;
/// The index is in the left side of a [`Zip`].
pub(crate) struct Left<At>(PhantomData<At>);
/// The index is in the right side of a [`Zip`].
pub(crate) struct Right<At>(PhantomData<At>);

/// A declaration with an index that answers the operator `Op`.
pub(crate) trait Answers<Op, At>: Declaration {
    /// The declaration of the term a query sends for `Op`, under the
    /// context this declaration derives its own term under.
    type Query: Declaration<Context = Self::Context>;

    /// The declaration of the query term.
    fn query_declaration(&self) -> Self::Query;
}

/// An equality index answers `Eq` with the term it stores.
impl Answers<op::Eq, Here> for EqualityOf {
    type Query = EqualityOf;

    fn query_declaration(&self) -> EqualityOf {
        EqualityOf
    }
}

impl<Op, At, A, B> Answers<Op, Left<At>> for Zip<A, B>
where
    A: Answers<Op, At>,
    B: Declaration<Context = A::Context>,
{
    type Query = A::Query;

    fn query_declaration(&self) -> Self::Query {
        self.0.query_declaration()
    }
}

impl<Op, At, A, B> Answers<Op, Right<At>> for Zip<A, B>
where
    A: Declaration,
    B: Answers<Op, At> + Declaration<Context = A::Context>,
{
    type Query = B::Query;

    fn query_declaration(&self) -> Self::Query {
        self.1.query_declaration()
    }
}

/// The query keeps the context conversion.
impl<Op, At, A, C> Answers<Op, At> for Accepting<A, C>
where
    A: Answers<Op, At>,
    C: Into<A::Context> + Clone + 'static,
{
    type Query = Accepting<A::Query, C>;

    fn query_declaration(&self) -> Self::Query {
        Accepting(self.0.query_declaration(), PhantomData)
    }
}

/// A conversion is of the stored target, so the query does not have it.
impl<Op, At, A, U, F, G> Answers<Op, At> for Convert<A, F, G>
where
    A: Answers<Op, At>,
    U: MaybeSend + 'static,
    F: FnOnce(A::Output) -> U + MaybeSend + 'static,
    G: Fn(U) -> A::Output,
{
    type Query = A::Query;

    fn query_declaration(&self) -> Self::Query {
        self.0.query_declaration()
    }
}

/// The query term is derived under the field's own context, as the stored
/// term is.
impl<Op, At, A> Answers<Op, At> for Under<A>
where
    A: Answers<Op, At>,
    A::Context: From<CallerContext>,
{
    type Query = Under<A::Query>;

    fn query_declaration(&self) -> Self::Query {
        Under(self.0.query_declaration(), self.1.clone())
    }
}

impl<Op, At, A> Answers<Op, At> for UnderField<A>
where
    A: Answers<Op, At>,
    A::Context: From<CallerContext>,
{
    type Query = UnderField<A::Query>;

    fn query_declaration(&self) -> Self::Query {
        UnderField(self.0.query_declaration(), self.1.clone())
    }
}

/// A query's value is the value itself, and not an entry of a record.
impl<Op, At, A> Answers<Op, At> for Entry<A>
where
    A: Answers<Op, At>,
{
    type Query = A::Query;

    fn query_declaration(&self) -> Self::Query {
        self.0.query_declaration()
    }
}

/// A field of a plan has the index or it does not. The query term of a
/// field without it is `None`.
impl<Op, At, A> Answers<Op, At> for Option<A>
where
    A: Answers<Op, At>,
{
    type Query = Option<A::Query>;

    fn query_declaration(&self) -> Self::Query {
        self.as_ref().map(Answers::query_declaration)
    }
}

impl<A: Declaration> Fields<A> {
    /// The declaration of the field `name`, for a query of that field.
    pub(crate) fn field(&self, name: &str) -> Option<&A> {
        self.0
            .iter()
            .find(|entry| entry.1 == name)
            .map(|entry| &entry.0)
    }
}
