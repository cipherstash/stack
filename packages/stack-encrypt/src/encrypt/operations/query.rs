//! [`IndexQuery`]: the term that a query sends, as a declaration.

use std::marker::PhantomData;

use recipher_aead::plaintext::{IntoSlot, Slot};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::traits::StageError;
use crate::encrypt::typed::IntoStoredPath;
use crate::encrypt::{
    outputs, Declaration, DeclaredOutput, EnclosingContext, EncryptFold, EncryptOutputFold,
    Encrypts, PartitionDeclaration, Path, PathDeclaration, PathLabelling,
};
#[cfg(doc)]
use crate::encrypt::{Unstated, ValueOf};
use crate::error::refusal;
#[cfg(doc)]
use crate::field_reference::QueryInput;
use crate::index::RangeQuery;
use crate::kms::MaybeSend;
use crate::op::{Arity, Input, One, Operator, Pair, Supports};
use crate::output::{list, EncryptedQuery, HList, Term};
use crate::target::Index;
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// The term that a query sends for the operator `Op`, through the index
/// `I`: the operation of the declaration that
/// [`query`](crate::encrypt::Declaration::query) returns.
///
/// The query is the index of the declaration that answers `Op`, in its
/// query form. The output is a map, with the term under the output key of
/// the index, such as `eq`.
///
/// The term is derived under the paths and the
/// partitions of the declaration, as the stored term is. So the query of
/// an exact index sends the term that is stored for the same value. The
/// query of the match index sends positions that the stored filter of a
/// matching value contains. A path segment can be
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
/// Each index says what a query is refused for, before any key is
/// requested. An exact index refuses what its [`Supports::prepare`]
/// refuses. The match index refuses what every match query refuses.
///
/// The query sends the term that the index derives. For the match index,
/// that is the filter of the tokens of the query. The verifier of
/// [`with_result_verifier`](crate::encrypt::EncryptCall::with_result_verifier)
/// checks a row by those tokens.
///
/// So the query calls neither
/// [`Supports::check_label`] nor [`Supports::query`]. Those two methods
/// take a [`Label`](crate::Label). The query of a field reference and the
/// EQL types call them. A query of a declaration records nothing beside
/// its term and the labels of its context.
///
/// The query takes a value as a field reference's query does
/// ([`QueryInput`]): an owned scalar, or text or bytes by reference. The
/// query copies a value given by reference, and wipes the copy. The value
/// is of the plaintext that the ciphertext states. So a query of
/// `ciphertext().of::<String>()` takes a `String` or a `&str`, and no
/// number. A query of `ciphertext().of::<NonEmpty<String>>()` takes a
/// [`NonEmpty<String>`](crate::NonEmpty) or a borrow of one. Its term is the
/// term of the same text under `of::<String>()`.
///
/// A query of `op::Between` takes its two bounds as a pair, `(low, high)`,
/// of one type. Under the key of the index, it writes a sequence of two
/// terms: the low bound, then the high bound. These are the two terms of
/// the older [`RangeQuery`], in its order.
///
/// The typed output of a query is an [`EncryptedQuery`]: the labelled path,
/// and the term as its own type. A query of `op::Between` has one
/// [`RangeQuery`] of the two terms. The output has no label. The term is
/// derived under each partition, as on the tree route.
/// [`typed`](crate::encrypt::EncryptCall::typed) returns it:
///
/// ```
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, equality, Declaration, EncryptionDeclaration};
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::op;
/// use stack_encrypt::output::{HList, EncryptedQuery};
/// use stack_encrypt::{segment, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
///
/// let email = ciphertext()
///     .of::<String>()
///     .index(equality())
///     .path(label(segment!("users")))
///     .path(label(segment!("email")));
///
/// let query: EncryptedQuery<HList![EqualityTerm]> = email
///     .query::<op::Eq>()
///     .encrypt("ada@example.com", &keyset)
///     .typed()
///     .await?;
///
/// let segments: Vec<&str> = query.path().segments().iter().map(|s| s.as_str()).collect();
/// assert_eq!(segments, ["users", "email"], "the query should have the labelled path");
///
/// let term: &EqualityTerm = query.term();
/// assert!(!term.as_bytes().is_empty(), "the query should have the equality term");
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A query takes the value or the pair that its operator takes, and the
/// compiler checks its type against the index. So a query goes into no
/// other declaration. A query is not the declaration of each element of a
/// sequence ([`ElementDeclaration`](crate::encrypt::ElementDeclaration)), a
/// field of a record, or an index.
///
/// `T` is the plaintext that the ciphertext of the index states, such as
/// `String` for `ciphertext().of::<String>()`. A query takes a value of
/// `T`, or a borrow of one ([`TakesQuery`]). A ciphertext can state no
/// plaintext ([`Unstated`]). Its query takes a value of any type that its
/// index takes.
#[derive(Clone, Copy)]
pub struct IndexQuery<I, Op, T> {
    index: I,
    operator: PhantomData<fn() -> (Op, T)>,
}

impl<I, Op, T> IndexQuery<I, Op, T> {
    /// The query of `Op` through `index`.
    pub(crate) fn new(index: I) -> Self {
        Self {
            index,
            operator: PhantomData,
        }
    }
}

impl<I, Op, T> PrivateTrait for IndexQuery<I, Op, T> {}

/// A query takes no value from the caller but the values of its
/// partitions. The adapters around the query declare them.
impl<I, Op, T> Declaration for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
{
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A query takes the paths of the declaration that it was made from.
impl<I, Op, T> PathDeclaration for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
{
}

/// The first segment of a path can be a label, or not.
impl<I, Op, T, Segment> PathLabelling<Segment> for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
{
}

/// A query takes the partition of the declaration that it was made from.
/// A query takes no bind: a term is never derived under a bind.
impl<I, Op, T, P> PartitionDeclaration for Path<IndexQuery<I, Op, T>, P>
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
    /// What the walk staged. `None` when the index refused the value.
    pub(crate) fn staged(&self) -> Option<&S> {
        match self {
            Self::Staged(staged) => Some(staged),
            Self::Refused(_) => None,
        }
    }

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

    /// The term of the typed output, from the term `T` of the index: `T`,
    /// or the [`RangeQuery`] of the terms of the two bounds.
    type Term<T: Term>: Term;

    /// The term of what the walk staged, or the terms of the two bounds,
    /// as the term of the typed output. Each term is derived under the
    /// context of a term in `outer`.
    fn derive_term<'a, I, K>(
        index: I,
        staged: Self::Staged<I::StagedPlaintext>,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Self::Term<I::Term>, K>
    where
        I: IndexDeclaration,
        K: 'static;

    /// The node under the key of `index`: the term of what the walk
    /// staged, or the term of each bound. Each term is derived under the
    /// context of a term in `outer`, as [`derive_term`](Self::derive_term)
    /// derives it.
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

    type Term<T: Term> = T;

    fn derive_term<'a, I, K>(
        index: I,
        staged: I::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, I::Term, K>
    where
        I: IndexDeclaration,
        K: 'static,
    {
        index.derive_term(staged, cipher, outer)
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
        Self::derive_term(index, staged, cipher, outer)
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

    type Term<T: Term> = RangeQuery<T>;

    fn derive_term<'a, I, K>(
        index: I,
        (low, high): (I::StagedPlaintext, I::StagedPlaintext),
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, RangeQuery<I::Term>, K>
    where
        I: IndexDeclaration,
        K: 'static,
    {
        index
            .clone()
            .derive_term(low, cipher, outer)
            .zip(index.derive_term(high, cipher, outer))
            .map(|(low, high)| RangeQuery::new(low, high))
    }

    fn derive<'a, I, K>(
        index: I,
        staged: (I::StagedPlaintext, I::StagedPlaintext),
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        I: IndexDeclaration,
        K: 'static,
    {
        let output_key = index.spec().output_key();
        Self::derive_term(index, staged, cipher, outer).map(move |range| {
            let (low, high) = range.into_bounds();
            outputs::range(output_key, low.into(), high.into())
        })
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

impl<I, Op, T> EncryptFold for IndexQuery<I, Op, T>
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

/// The output of a query: the labelled path, and the term that the
/// operator derives. A query has no label and no ciphertext.
#[diagnostic::do_not_recommend]
impl<I, Op, T, PATH, LABELS> DeclaredOutput<PATH, LABELS> for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
    Op::Arity: QueryArity,
{
    type Output = EncryptedQuery<HList![<Op::Arity as QueryArity>::Term<I::Term>]>;
}

/// The typed route derives the term as the tree route does: under the
/// paths and the partitions, after the same checks. Each label of the
/// context goes into the context of the term, and none into the output.
/// Every refusal comes before any key is requested.
#[diagnostic::do_not_recommend]
impl<I, Op, T, PATH, LABELS> EncryptOutputFold<PATH, LABELS, ((), ())> for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
    Op::Arity: QueryArity,
    PATH: IntoStoredPath,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, ((), ())>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let EnclosingContext { context, path, .. } = enclosing;
        let path = path.into_stored_path();
        staged
            .into_result()
            .and_then(|staged| context.check().map(|()| staged))
            .map(|staged| {
                <Op::Arity as QueryArity>::derive_term(self.index, staged, cipher, &context)
                    .map(move |term| EncryptedQuery::from_parts(path, list![term]))
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A query takes the value that its operator takes, of a type that the
/// index takes for a query of the plaintext `T` ([`TakesQuery`]). The
/// arity of the operator says the form of the value ([`StagesQuery`]): one
/// value, or a pair of two bounds.
///
/// The compiler finds the arity from the operator. The plaintext that the
/// ciphertext states then fixes the type of the value. So an integer
/// literal given to a query of a `u32` takes the type `u32`.
impl<I, Op, T, V> Encrypts<V> for IndexQuery<I, Op, T>
where
    I: IndexDeclaration,
    Op: Operator,
    Op::Arity: StagesQuery<Op, I, V, T>,
{
    fn stage(
        &self,
        value: V,
    ) -> Result<QueryStaged<<Op::Arity as QueryArity>::Staged<I::StagedPlaintext>>, StageError>
    {
        <Op::Arity as StagesQuery<Op, I, V, T>>::stage_query(&self.index, value)
    }
}

/// An index that a query takes `V` for: the value of a query of one
/// value, or each bound of a pair. The ciphertext of the index states the
/// plaintext `T`. The index names the type of the value that the query stores. It
/// also names the index that says what a query of a pair refuses
/// ([`Supports`]).
///
/// | Index | What a query takes | [`Via`](Self::Via) |
/// |---|---|---|
/// | [`equality()`](crate::encrypt::equality()) | A value of `T`, or a borrow of one, that a field reference's query takes ([`QueryInput`] and [`ValueOf`]). With no stated plaintext, any value that a field reference's query takes | The equality index |
/// | An order index over `U` | A `U`, or a reference to one ([`QueryValueOf`](crate::encrypt::operations::QueryValueOf)) | The order index, with the term of its scheme: [`Ore`](crate::Ore), [`Ope`](crate::Ope), or [`OreBlock`](crate::OreBlock) |
/// | [`matching()`](crate::encrypt::matching()) | Text ([`MatchText`](crate::encrypt::operations::MatchText)) | The match index |
///
/// An order index is over the type that the ciphertext states, or the
/// type in its `Option`. The match index is on text. So those two check
/// the value against `T` with their own type.
///
/// Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a query of a declaration of `{T}` does not take a value of the type `{V}`",
    label = "the declaration states `{T}` as its plaintext",
    note = "give a `{T}`, or a borrow of one: a `&str` for a `String`, or a `&[u8]` for a `Vec<u8>`",
    note = "a plaintext that is not an `Option` takes no `Option`"
)]
pub trait TakesQuery<V, T>: IndexDeclaration + PrivateTrait<QueryOf<V>> {
    /// The value that the query stores: the value it was given, owned. The
    /// query wipes it when it is derived, refused, or dropped.
    type Value: Zeroize + 'static;

    /// The index that says what a query of a pair refuses
    /// ([`Supports`]). Each index of this crate names itself.
    type Via;

    /// The index that says what a query of a pair refuses.
    fn via(&self) -> &Self::Via;

    /// `value`, owned.
    fn into_value(value: V) -> Self::Value;
}

/// What a query of `Op` through the index `I` stages from `V`, for the
/// arity of `Op`, on a ciphertext that states the plaintext `T`. [`One`]
/// stages one value. [`Pair`] stages the two bounds of a pair,
/// `(low, high)`.
///
/// The index prepares the query before any value is walked. So a refused
/// query requests no key.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait StagesQuery<Op, I, V, T>: QueryArity + PrivateTrait<QueryOf<(Op, I, V, T)>>
where
    I: IndexDeclaration,
{
    /// What the query stages from `value`, or why the index refused it.
    fn stage_query(
        index: &I,
        value: V,
    ) -> Result<QueryStaged<Self::Staged<I::StagedPlaintext>>, StageError>;
}

/// The parameter of [`PrivateTrait`] for the traits of a query, over the
/// parameters `P` of the trait.
///
/// An impl of [`TakesQuery`] or [`StagesQuery`] is for every value of
/// some kind. So the impl of `PrivateTrait` beside it is too. With this
/// parameter, that impl gives a type nothing that another trait takes.
pub struct QueryOf<P>(PhantomData<fn() -> P>);

impl<Op, I, V, T> PrivateTrait<QueryOf<(Op, I, V, T)>> for One where I: TakesQuery<V, T> {}

impl<Op, I, Q, T> PrivateTrait<QueryOf<(Op, I, (Q, Q), T)>> for Pair where I: TakesQuery<Q, T> {}

/// A query of one value. The value is one that the index takes for a
/// query ([`TakesQuery`]). The index prepares the query of `Op` from that
/// value ([`PreparesQuery`]).
impl<Op, I, V, T> StagesQuery<Op, I, V, T> for One
where
    Op: Operator<Arity = One>,
    I: TakesQuery<V, T> + PreparesQuery<Op, <I as TakesQuery<V, T>>::Value>,
{
    fn stage_query(index: &I, value: V) -> Result<QueryStaged<I::StagedPlaintext>, StageError> {
        index.prepare_query(I::into_value(value))
    }
}

/// How an index prepares a query of `Op` from its value `In`: it refuses
/// the value, or stages it for the fold of the query.
///
/// An exact index and the match index stage a query in two ways. An exact
/// index sends the term that it stores for the same value. So its query
/// stages the value as a stored value is staged. The match index sends a
/// filter of the tokens of a query, and these are not the tokens that it
/// stores for the same text. So its query tokenizes the text as a query.
///
/// For example, a query of `"Ada"` through the equality index stages the
/// value that the index stages to store `"Ada"`. Through the match index,
/// it stages the tokens that a query of `"Ada"` asks for.
///
/// | Index | What it refuses | What the query stages |
/// |---|---|---|
/// | An exact index: [`equality()`](crate::encrypt::equality()), or an order index | What its [`Supports::prepare`] refuses | What the index stages from a stored value ([`Encrypts`]) |
/// | [`matching()`](crate::encrypt::matching()) | Options that the index cannot use, text with no normal form, and text with no token | The tokens of the text, as a query |
///
/// A refused value is wiped. No key is requested for it.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait PreparesQuery<Op, In>: IndexDeclaration {
    /// What the query stages from `value`, or why the index refused it.
    ///
    /// # Errors
    ///
    /// Why the walk refused the value.
    fn prepare_query(&self, value: In) -> Result<QueryStaged<Self::StagedPlaintext>, StageError>;
}

/// An exact index refuses what its [`Supports::prepare`] refuses. It then
/// stages the value as it stages a stored one.
///
/// The bound says that the query term of the index is its term, with
/// nothing to verify. So the declaration's term is the bytes of the
/// index's own term ([`Index::Term`]). An index whose query is not its
/// term is not an exact index.
impl<Op, In, I> PreparesQuery<Op, In> for I
where
    Op: Operator,
    In: Input<Op::Arity> + Zeroize,
    I: IndexDeclaration
        + Encrypts<In>
        + Index<In>
        + Supports<Op, In, Verifier = (), Query = <I as Index<In>>::Term>,
{
    fn prepare_query(&self, mut value: In) -> Result<QueryStaged<I::StagedPlaintext>, StageError> {
        match Supports::<Op, In>::prepare(self, &value) {
            Ok(()) => self.stage(value).map(QueryStaged::Staged),
            Err(error) => {
                value.zeroize();
                Ok(QueryStaged::Refused(error))
            }
        }
    }
}

/// A query of a pair, such as `op::Between`, takes its two bounds,
/// `(low, high)`, as a query of one value takes its value. The two bounds
/// are of one type. The index prepares the query before either bound is
/// walked.
///
/// The bound says that the query of the index is the [`RangeQuery`] of
/// its terms, with nothing to verify. The query sends the term of each
/// bound, in the order of the `RangeQuery`: low, then high. The query does
/// not compare the bounds, as the older query does not.
impl<Op, I, Q, T> StagesQuery<Op, I, (Q, Q), T> for Pair
where
    Op: Operator<Arity = Pair>,
    I: TakesQuery<Q, T> + Encrypts<<I as TakesQuery<Q, T>>::Value>,
    I::Via: Index<<I as TakesQuery<Q, T>>::Value>
        + Supports<
            Op,
            (
                <I as TakesQuery<Q, T>>::Value,
                <I as TakesQuery<Q, T>>::Value,
            ),
            Verifier = (),
            Query = RangeQuery<<I::Via as Index<<I as TakesQuery<Q, T>>::Value>>::Term>,
        >,
{
    fn stage_query(
        index: &I,
        (low, high): (Q, Q),
    ) -> Result<QueryStaged<(I::StagedPlaintext, I::StagedPlaintext)>, StageError> {
        let mut bounds = (I::into_value(low), I::into_value(high));
        if let Err(error) = Supports::<Op, _>::prepare(index.via(), &bounds) {
            bounds.0.zeroize();
            bounds.1.zeroize();
            return Ok(QueryStaged::Refused(error));
        }
        let (low, mut high) = bounds;
        match index.stage(low) {
            Ok(low) => index
                .stage(high)
                .map(|high| QueryStaged::Staged((low, high))),
            Err(refusal) => {
                high.zeroize();
                Err(refusal)
            }
        }
    }
}
