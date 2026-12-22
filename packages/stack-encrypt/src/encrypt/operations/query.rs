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
use crate::field_reference::QueryInput;
use crate::op::{One, Operator, Supports};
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
/// A query takes one value, and the compiler checks its type against the
/// index. So a query goes into no other declaration. A query is not the
/// declaration of each element of a sequence
/// ([`ElementDeclaration`](crate::encrypt::ElementDeclaration)), a field of
/// a record, or an index.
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

/// What the call of the query stages: what the index stages from the
/// walk, or why the index's [`Supports`] impl refused the value.
pub enum QueryStaged<I: IndexDeclaration> {
    /// The index accepted the value, and the walk staged it.
    Staged(I::StagedPlaintext),
    /// Why the index's [`Supports::prepare`] refused the value. The value
    /// is not walked.
    Refused(Error),
}

impl<I: IndexDeclaration> QueryStaged<I> {
    /// What the walk staged, or why the index refused the value.
    fn into_result(self) -> Result<I::StagedPlaintext, Error> {
        match self {
            Self::Staged(index) => Ok(index),
            Self::Refused(error) => Err(error),
        }
    }
}

/// The slot of a query's sink: what the sink of the index returns, as what
/// the query staged.
pub struct AsQueryStaged<I>(PhantomData<fn() -> I>);

impl<I: IndexDeclaration> Slot<I::StagedPlaintext> for AsQueryStaged<I> {
    type Ok = QueryStaged<I>;

    fn put(self, staged: I::StagedPlaintext) -> QueryStaged<I> {
        QueryStaged::Staged(staged)
    }
}

impl<I, Op> EncryptFold for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
{
    type StagedPlaintext = QueryStaged<I>;
    type Sink<'s>
        = IntoSlot<I::Sink<'s>, AsQueryStaged<I>>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        IntoSlot::new(self.index.sink(), AsQueryStaged(PhantomData))
    }

    /// Check the context, then derive the term under the paths and the
    /// partitions. Write the term under the output key of the index. Each
    /// label of the context goes before the term, as the stored value
    /// writes it. Every refusal comes before any key is requested.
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
            .and_then(|index| outer.check().map(|()| index))
            // Each label of the context, as the stored value writes it: the
            // path, then each partition. A query has no bind.
            .and_then(|index| outer.label_frames().map(|labels| (index, labels)))
            .map(|(index, labels)| {
                let output_key = self.index.spec().output_key();
                self.index
                    .derive_term(index, cipher, &outer)
                    .map(move |term| {
                        outputs::after_labels(labels, outputs::term(output_key, term.into()))
                    })
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A query takes the values that a field reference's query takes
/// ([`QueryInput`]), of a type that the index answers `Op` for
/// ([`Supports`]). The index prepares the query before the value is
/// walked. So a refused query requests no key.
///
/// The bound says that the query term of the index is of the type of its
/// term, with nothing to verify. The query sends the term that the index
/// derives. An index whose query is not its term is not an index of a
/// declaration.
///
/// The operators of one value are answered here. An operator that takes a
/// pair, such as `op::Between`, is not.
impl<I, Op, V> Encrypts<V> for IndexQuery<I, Op>
where
    Op: Operator<Arity = One>,
    V: QueryInput,
    I: IndexDeclaration
        + Encrypts<V::Value>
        + Supports<Op, V::Value, Verifier = (), Query = <I as IndexDeclaration>::Term>
        + Index<V::Value, Term = <I as IndexDeclaration>::Term>,
{
    fn stage(&self, value: V) -> Result<QueryStaged<I>, StageError> {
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
