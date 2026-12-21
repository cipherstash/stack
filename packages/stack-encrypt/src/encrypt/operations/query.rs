//! [`IndexQuery`]: the term that a query sends, as a declaration.

use std::marker::PhantomData;

use recipher_aead::plaintext::{IntoSlot, Slot};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling,
};
use crate::error::refusal;
use crate::field_reference::QueryInput;
use crate::index::RangeQuery;
use crate::op::{Arity, One, Operator, Pair, Supports};
use crate::target::Index;
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// The term that a query sends for the operator `Op`, through the index
/// `I`: the operation of the declaration that
/// [`query`](crate::encrypt::Declaration::query) returns.
///
/// The query is the index of the declaration that answers `Op`, in its
/// query form. The output is a map, with the term under the output key of
/// the index, such as `eq`. The term is derived under the paths and the
/// partitions of the declaration, as the stored term is. So the query
/// sends the term that is stored for the same value. A path segment can be
/// any text that [`segment!`](crate::segment) takes, here as in the stored
/// value.
///
/// The query writes a node for each label of its context before the term,
/// as the stored value writes them after its output:
///
/// - the `path` node, when the path is a label;
/// - then the node of each partition that is a label, under the name of
///   the partition, such as `tenant_id`.
///
/// Each node has the bytes of the same node of the stored value. So a
/// query of the labelled path `users`, `email` under the labelled
/// partition `tenant_id` has the keys `path`, `tenant_id`, then `eq`. A
/// visitor that builds a query value reads the table and the column from
/// the `path` node. A query has no bind, and no `c` node.
///
/// The index's [`Supports`] impl for `Op` says what a query is refused
/// for ([`Supports::prepare`]), before any key is requested. The query
/// term of an index of a declaration has the type of the term that it
/// stores, and the query sends that term. So the query calls neither
/// [`Supports::check_label`] nor [`Supports::query`]. Those two methods
/// take a [`Label`](crate::Label). The query of a field reference and the
/// EQL types call them. A query of a declaration records nothing beside
/// its term and the labels of its context.
///
/// The query takes a value as a field reference's query does
/// ([`QueryInput`]): an owned scalar, or text or bytes by reference. The
/// query copies a value given by reference, and wipes the copy.
///
/// A query of `op::Between` takes its two bounds as a pair, `(low, high)`,
/// of one type. Under the key of the index, it writes a sequence of two
/// terms: the low bound, then the high bound. These are the two terms of
/// the older [`RangeQuery`], in its order.
///
/// A query takes the value or the pair that its operator takes, and the
/// compiler checks its type against the index. So a query goes into no
/// other declaration. A query is not the declaration of each element of a
/// sequence ([`ElementDeclaration`](crate::encrypt::ElementDeclaration)), a
/// field of a record, or an index.
#[derive(Clone, Copy)]
pub struct IndexQuery<I, Op> {
    index: I,
    operator: PhantomData<fn() -> Op>,
}

impl<I, Op> IndexQuery<I, Op> {
    /// The query of `Op` through `index`.
    pub(crate) fn new(index: I) -> Self {
        Self {
            index,
            operator: PhantomData,
        }
    }
}

impl<I, Op> PrivateTrait for IndexQuery<I, Op> {}

/// A query takes no value from the caller but the values of its
/// partitions. The adapters around the query declare them.
impl<I, Op> Declaration for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
{
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A query takes the paths of the declaration that it was made from.
impl<I, Op> PathDeclaration for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
{
}

/// The first segment of a path can be a label, or not.
impl<I, Op, Segment> PathLabelling<Segment> for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
{
}

/// A query takes the partition of the declaration that it was made from.
/// A query takes no bind: a term is never derived under a bind.
impl<I, Op, P> PartitionDeclaration for Path<IndexQuery<I, Op>, P>
where
    I: IndexDeclaration,
    Op: Operator,
    P: IntoPath,
{
}

/// What the call of a query stages: what the index staged from each value
/// that it walked. Or why the index's [`Supports`] impl refused the value.
pub enum QueryStaged<S> {
    /// The index accepted the value, and the walk staged it.
    Staged(S),
    /// Why the index's [`Supports::prepare`] refused the value. The value
    /// is not walked.
    Refused(Error),
}

impl<S> QueryStaged<S> {
    /// What the walk staged, or why the index refused the value.
    fn into_result(self) -> Result<S, Error> {
        match self {
            Self::Staged(staged) => Ok(staged),
            Self::Refused(error) => Err(error),
        }
    }
}

/// The arity of the operator of a query: what the query stages, and the
/// node that it writes under the key of the index.
///
/// | Arity | What the query stages | The node under the key of the index |
/// |---|---|---|
/// | [`One`] | What the index stages from the value | The term of the value |
/// | [`Pair`] | What the index stages from each bound | A sequence of two terms: the low bound, then the high bound |
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait QueryArity: Arity {
    /// What the query stages, from what the index stages from one value:
    /// `S`, or one `S` for each bound.
    type Staged<S>;

    /// What the query stages from one walk into its sink.
    ///
    /// A query stages its value with
    /// [`stage`](crate::encrypt::Encrypts::stage), and no walk of a
    /// value goes into its sink. A pair is two walks, so a query of a pair
    /// refuses one walk with an internal error. What the walk staged is
    /// dropped, and that wipes it.
    fn put<S>(staged: S) -> QueryStaged<Self::Staged<S>>;

    /// The node under the key of `index`: the term of what the walk
    /// staged, or the term of each bound. Each term is derived under the
    /// context of a term in `outer`.
    fn derive<'a, I, K>(
        index: I,
        staged: Self::Staged<I::StagedPlaintext>,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        I: IndexDeclaration,
        K: 'static;
}

/// One value, and its term.
impl QueryArity for One {
    type Staged<S> = S;

    fn put<S>(staged: S) -> QueryStaged<S> {
        QueryStaged::Staged(staged)
    }

    fn derive<'a, I, K>(
        index: I,
        staged: I::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        I: IndexDeclaration,
        K: 'static,
    {
        let output_key = index.spec().output_key();
        index
            .derive_term(staged, cipher, outer)
            .map(move |term| outputs::term(output_key, term.into()))
    }
}

/// Two bounds, and a term for each. The two terms are derived under one
/// context, with the one key request of that context.
impl QueryArity for Pair {
    type Staged<S> = (S, S);

    fn put<S>(staged: S) -> QueryStaged<(S, S)> {
        drop(staged);
        QueryStaged::Refused(refusal::Error::Internal.into())
    }

    fn derive<'a, I, K>(
        index: I,
        (low, high): (I::StagedPlaintext, I::StagedPlaintext),
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        I: IndexDeclaration,
        K: 'static,
    {
        let output_key = index.spec().output_key();
        index
            .clone()
            .derive_term(low, cipher, outer)
            .zip(index.derive_term(high, cipher, outer))
            .map(move |(low, high)| outputs::range(output_key, low.into(), high.into()))
    }
}

/// The slot of a query's sink: what the sink of the index returns, as what
/// the query of the arity `A` stages.
pub struct AsQueryStaged<I, A>(PhantomData<fn() -> (I, A)>);

impl<I, A> Slot<I::StagedPlaintext> for AsQueryStaged<I, A>
where
    I: IndexDeclaration,
    A: QueryArity,
{
    type Ok = QueryStaged<A::Staged<I::StagedPlaintext>>;

    fn put(self, staged: I::StagedPlaintext) -> Self::Ok {
        A::put(staged)
    }
}

impl<I, Op> EncryptFold for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
    Op::Arity: QueryArity,
{
    type StagedPlaintext = QueryStaged<<Op::Arity as QueryArity>::Staged<I::StagedPlaintext>>;
    type Sink<'s>
        = IntoSlot<I::Sink<'s>, AsQueryStaged<I, Op::Arity>>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        IntoSlot::new(self.index.sink(), AsQueryStaged(PhantomData))
    }

    /// Check the context, then derive the term under the paths and the
    /// partitions. Write the term under the output key of the index, or
    /// for a pair the two terms. Each label of the context goes before the
    /// term, as the stored value writes it. Every refusal comes before any
    /// key is requested.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        staged
            .into_result()
            .and_then(|staged| outer.check().map(|()| staged))
            // Each label of the context, as the stored value writes it: the
            // path, then each partition. A query has no bind.
            .and_then(|staged| outer.label_frames().map(|labels| (staged, labels)))
            .map(|(staged, labels)| {
                <Op::Arity as QueryArity>::derive(self.index, staged, cipher, &outer)
                    .map(move |node| outputs::after_labels(labels, node))
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A query of one value takes the values that a field reference's query
/// takes ([`QueryInput`]), of a type that the index answers `Op` for
/// ([`Supports`]). The index prepares the query before the value is
/// walked. So a refused query requests no key.
///
/// The bound says that the query term of the index is its term, with
/// nothing to verify. The query sends the term that the index derives:
/// the declaration's term is the bytes of the index's own term
/// ([`Index::Term`]). An index whose query is not its term is not an
/// index of a declaration.
impl<I, Op, V> Encrypts<V> for IndexQuery<I, Op>
where
    Op: Operator<Arity = One>,
    V: QueryInput,
    I: IndexDeclaration
        + Encrypts<V::Value>
        + Index<V::Value>
        + Supports<Op, V::Value, Verifier = (), Query = <I as Index<V::Value>>::Term>,
{
    fn stage(&self, value: V) -> Result<QueryStaged<I::StagedPlaintext>, StageError> {
        let mut owned = value.into_value();
        match Supports::<Op, V::Value>::prepare(&self.index, &owned) {
            Ok(()) => self.index.stage(owned).map(QueryStaged::Staged),
            Err(error) => {
                owned.zeroize();
                Ok(QueryStaged::Refused(error))
            }
        }
    }
}

/// A query of a pair, such as `op::Between`, takes its two bounds,
/// `(low, high)`, as a query of one value takes its value. The two bounds
/// are of one type. The index prepares the query before either bound is
/// walked. So a refused query requests no key.
///
/// The bound says that the query of the index is the [`RangeQuery`] of
/// its terms, with nothing to verify. The query sends the term of each
/// bound, in the order of the `RangeQuery`: low, then high. The query does
/// not compare the bounds, as the older query does not.
impl<I, Op, Q> Encrypts<(Q, Q)> for IndexQuery<I, Op>
where
    Op: Operator<Arity = Pair>,
    Q: QueryInput,
    I: IndexDeclaration
        + Encrypts<Q::Value>
        + Index<Q::Value>
        + Supports<
            Op,
            (Q::Value, Q::Value),
            Verifier = (),
            Query = RangeQuery<<I as Index<Q::Value>>::Term>,
        >,
{
    fn stage(
        &self,
        (low, high): (Q, Q),
    ) -> Result<QueryStaged<(I::StagedPlaintext, I::StagedPlaintext)>, StageError> {
        let mut bounds = (low.into_value(), high.into_value());
        if let Err(error) = Supports::<Op, (Q::Value, Q::Value)>::prepare(&self.index, &bounds) {
            bounds.0.zeroize();
            bounds.1.zeroize();
            return Ok(QueryStaged::Refused(error));
        }
        let (low, mut high) = bounds;
        match self.index.stage(low) {
            Ok(low) => self
                .index
                .stage(high)
                .map(|high| QueryStaged::Staged((low, high))),
            Err(refusal) => {
                high.zeroize();
                Err(refusal)
            }
        }
    }
}
