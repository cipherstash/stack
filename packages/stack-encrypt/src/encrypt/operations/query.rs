//! [`IndexQuery`]: the term that a query sends, as a declaration.

use std::marker::PhantomData;

use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, WalkError,
};
use crate::error::refusal;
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
/// walk, and what the index's [`Supports`] impl said about the value.
pub struct QueryStaged<I: IndexDeclaration> {
    /// What the walk of the value staged for the index.
    index: I::StagedPlaintext,
    /// `Ok` when the index's [`Supports::prepare`] accepted the value, or
    /// why it refused the value. `None` before the value is staged.
    prepared: Option<Result<(), Error>>,
}

impl<I: IndexDeclaration> Default for QueryStaged<I> {
    fn default() -> Self {
        Self {
            index: I::StagedPlaintext::default(),
            prepared: None,
        }
    }
}

impl<I, Op> EncryptFold for IndexQuery<I, Op>
where
    I: IndexDeclaration,
    Op: Operator,
{
    type StagedPlaintext = QueryStaged<I>;
    type Sink<'s>
        = I::Sink<'s>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        self.index.sink(&mut staged.index)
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
        let QueryStaged { index, prepared } = staged;
        prepared
            // Every call stages the value with `stage` before it folds. A
            // query is not the declaration of an element, a field, or an
            // index. So no other declaration walks a value into the sink of
            // a query alone.
            .unwrap_or_else(|| Err(refusal::Error::Internal.into_crate()))
            .and_then(|()| outer.check())
            // Each label of the context, as the stored value writes it: the
            // path, then each partition. A query has no bind.
            .and_then(|()| outer.label_frames())
            .map(|labels| {
                let output_key = self.index.spec().key();
                // A null that is not stored has no term to find. The query
                // then writes nothing: no label and no term.
                self.index
                    .derive_term(index, cipher, &outer)
                    .map(move |term| match term {
                        Some(term) => {
                            outputs::after_labels(labels, outputs::term(output_key, term.into()))
                        }
                        None => outputs::nothing(),
                    })
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }

    fn is_omitted(staged: &Self::StagedPlaintext) -> bool {
        I::is_omitted(&staged.index)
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
    /// What the index gives for the value: an `Option` of the outputs for
    /// an `Option`. A query of `None::<String>` gives `None`: a stored
    /// value of the declaration has no term for that null.
    type Encrypted = <I as Encrypts<V::Value>>::Encrypted;

    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        let mut owned = value.into_value();
        match Supports::<Op, V::Value>::prepare(&self.index, &owned) {
            Ok(()) => {
                staged.prepared = Some(Ok(()));
                self.index.stage(owned, &mut staged.index)
            }
            Err(error) => {
                owned.zeroize();
                staged.prepared = Some(Err(error));
                Ok(())
            }
        }
    }
}
