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
use crate::op::{One, Operator, QueryToken, Supports};
use crate::target::Index;
use crate::{Error, KeysetCipher, Label, Pending, PlanError, StackCipherText};

/// The term that a query sends for the operator `Op`, through the index
/// `I`: the operation of the declaration that
/// [`query`](crate::encrypt::Declaration::query) returns.
///
/// The query is the index of the declaration that answers `Op`, in its
/// query form. The output is a map with one entry: the index's key, and
/// the term. The index's [`Supports`] impl for `Op` says what the term is,
/// and what a query is refused for.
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
    /// The [`Supports`] impl that the type of the value chose, or why it
    /// refused the value. `None` before the value is staged.
    prepared: Option<Result<Prepared<I>, Error>>,
}

impl<I: IndexDeclaration> Default for QueryStaged<I> {
    fn default() -> Self {
        Self {
            index: I::StagedPlaintext::default(),
            prepared: None,
        }
    }
}

/// The two methods of the [`Supports`] impl that the type of the value
/// chose. The fold does not know that type, so the stage keeps them.
struct Prepared<I: IndexDeclaration> {
    /// [`Supports::check_label`].
    check_label: fn(&I, &Label, bool) -> Result<(), Error>,
    /// [`Supports::query`], with the term made into its bytes.
    query: fn(I::Term, QueryToken) -> Vec<u8>,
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

    /// Check the context against the index, then derive the term, then
    /// make the query term from it. Every refusal comes before any key is
    /// requested.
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
        let prepared = match prepared {
            Some(Ok(prepared)) => prepared,
            Some(Err(error)) => return Pending::failed(cipher, error),
            // Every call stages the value with `stage` before it folds. A
            // query is not the declaration of an element, a field, or an
            // index. So no other declaration walks a value into the sink of
            // a query alone.
            None => return Pending::failed(cipher, refusal::Error::Internal.into_crate()),
        };
        if let Err(error) = outer.check() {
            return Pending::failed(cipher, error);
        }
        // A query term records the paths that it was derived under, as an
        // EQL query value records its column. So the paths must be a
        // label.
        let (label, extended) = match outer.term_label() {
            Ok(label) => label,
            Err(error) => return Pending::failed(cipher, PlanError::ContextLabel(error).into()),
        };
        if let Err(error) = (prepared.check_label)(&self.index, &label, extended) {
            return Pending::failed(cipher, error);
        }
        let token = QueryToken::new(label, extended);
        let key = self.index.spec().key();
        let query = prepared.query;
        self.index
            .derive_term(index, cipher, &outer)
            .map(move |term| outputs::term(key, query(term, token)))
    }
}

/// A query takes the values that a field reference's query takes
/// ([`QueryInput`]), of a type that the index answers `Op` for
/// ([`Supports`]). The index prepares the query before the value is
/// walked. So a refused query requests no key.
///
/// The operators of one value are answered here. An operator that takes a
/// pair, such as `op::Between`, is not.
impl<I, Op, V> Encrypts<V> for IndexQuery<I, Op>
where
    Op: Operator<Arity = One>,
    V: QueryInput,
    I: IndexDeclaration
        + Encrypts<V::Value>
        + Supports<Op, V::Value, Verifier = ()>
        + Index<V::Value, Term = <I as IndexDeclaration>::Term>,
    <I as Supports<Op, V::Value>>::Query: Into<Vec<u8>>,
{
    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        let mut owned = value.into_value();
        match Supports::<Op, V::Value>::prepare(&self.index, &owned) {
            Ok(()) => {
                staged.prepared = Some(Ok(Prepared {
                    check_label: <I as Supports<Op, V::Value>>::check_label,
                    query: |term, token| {
                        <I as Supports<Op, V::Value>>::query((), term, token).into()
                    },
                }));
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
