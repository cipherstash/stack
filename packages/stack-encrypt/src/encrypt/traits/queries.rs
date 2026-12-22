//! The [`Queries`] trait.

use crate::context::{AtMostFour, IntoBind, IntoPartition, IntoPath};
use crate::encrypt::adapters::{FoundIndex, IndexAnswering, IndexDeclaration, TakesAnIndex};
use crate::encrypt::{Bind, Declaration, IndexQuery, Partition, Path};
use crate::op::Operator;

/// A declaration with an index that answers the operator `Op`.
/// [`Query`](Self::Query) is the declaration of the term that a query of
/// `Op` sends: the index's query term, under the declaration's own paths
/// and partitions.
///
/// [`query`](Declaration::query) is the method. A declaration has this
/// trait when exactly one of its indexes answers `Op`: its answer to `Op`
/// is [`Yes`](crate::op::Yes) ([`OperatorAnswer`](crate::op::OperatorAnswer)).
/// [`index`](Declaration::index) takes no second index for an operator.
/// A JSON tree has a query of [`op::Contains`](crate::op::Contains),
/// [`op::ContainedBy`](crate::op::ContainedBy), and
/// [`op::AtPath`](crate::op::AtPath) of `op::Eq`, `op::Lt`, `op::Lte`,
/// `op::Gt`, `op::Gte`, or `op::Between`.
///
/// | Declaration | Its query |
/// |---|---|
/// | A ciphertext with an index that answers `Op` | The index, in the form of a query ([`IndexQuery`]) |
/// | A JSON tree, [`json_tree()`](crate::encrypt::json_tree()), for an operator that it answers | The query of the document ([`JsonTreeQuery`](crate::encrypt::operations::JsonTreeQuery)) |
/// | `a` with a path or a partition | The query of `a`, with the same path or partition |
/// | `a` with a bind | The query of `a`. A term is never derived under a bind |
///
/// The query takes the [`given`](crate::context::given()) partitions that
/// the declaration takes, and no bind. So a query call gives the partition
/// as an encrypt call does.
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no index that answers `{Op}`",
    label = "this declaration has no `query::<{Op}>()`",
    note = "an index goes on a ciphertext, with `ciphertext().index(..)`: the equality index, `equality()`, answers `op::Eq`. An order index, `ore()`, `ope()`, or `ore_block()`, answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`, and `op::Eq` when its type is not text. The match index, `matching()`, answers `op::Matches`",
    note = "a value in the clear, a JSON document, and a record take no index. A JSON tree, `json_tree()`, still has queries: it answers `op::Contains`, `op::ContainedBy`, and `op::AtPath` of `op::Eq` or of an ordering"
)]
pub trait Queries<Op: Operator>: Declaration {
    /// The declaration of the term that a query of `Op` sends.
    type Query: Declaration<
        GivenPartitions = Self::GivenPartitions,
        GivenBinds = (),
        GivenPaths = Self::GivenPaths,
    >;

    /// The query of `Op`. Only [`query`](Declaration::query) calls this
    /// method.
    #[doc(hidden)]
    fn into_query(self) -> Self::Query;
}

/// A ciphertext, with or without an index: the query is the index that
/// answers `Op`. A ciphertext with no index for `Op` has no query.
impl<Op, D> Queries<Op> for D
where
    Op: Operator,
    D: TakesAnIndex<GivenPartitions = (), GivenBinds = (), GivenPaths = ()> + IndexAnswering<Op>,
    D::Found: FoundIndex<Op>,
    <D::Found as FoundIndex<Op>>::Index: IndexDeclaration,
{
    type Query = IndexQuery<<D::Found as FoundIndex<Op>>::Index, Op>;

    fn into_query(self) -> Self::Query {
        IndexQuery::new(self.found().index())
    }
}

/// The query has the path of the declaration.
impl<Op, A, P> Queries<Op> for Path<A, P>
where
    Op: Operator,
    A: Queries<Op>,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
    P::Given<<A::Query as Declaration>::GivenPaths>: AtMostFour,
{
    type Query = Path<A::Query, P>;

    fn into_query(self) -> Self::Query {
        Path(self.0.into_query(), self.1)
    }
}

/// The query has the partition of the declaration. A `given` partition is
/// given to the query call, as to an encrypt call.
impl<Op, A, P> Queries<Op> for Partition<A, P>
where
    Op: Operator,
    A: Queries<Op>,
    P: IntoPartition,
    Self: Declaration,
    Partition<A::Query, P>: Declaration<
        GivenPartitions = Self::GivenPartitions,
        GivenBinds = (),
        GivenPaths = Self::GivenPaths,
    >,
{
    type Query = Partition<A::Query, P>;

    fn into_query(self) -> Self::Query {
        Partition(self.0.into_query(), self.1)
    }
}

/// A term is never derived under a bind. So the query has no bind.
impl<Op, A, B> Queries<Op> for Bind<A, B>
where
    Op: Operator,
    A: Queries<Op>,
    B: IntoBind,
    Self: Declaration<GivenPartitions = A::GivenPartitions, GivenPaths = A::GivenPaths>,
{
    type Query = A::Query;

    fn into_query(self) -> Self::Query {
        self.0.into_query()
    }
}
