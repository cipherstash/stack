//! The [`Indexed`] adapter, and the search for the index that answers an
//! operator.

use recipher_aead::plaintext::Tee;
use recipher_aead::{Encrypt, Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{IntoBind, IntoPartition, IntoPath, OuterContext};
use crate::decrypt::{DecryptFold, Decrypts};
use crate::encrypt::record::{FieldContext, UnderAFieldPath};
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    outputs, Bind, BindDeclaration, Ciphertext, Declaration, EncryptFold, Encrypts, OrderIndex,
    Partition, PartitionDeclaration, Path, PathDeclaration, PathLabelling,
};
use crate::op::{
    AnswersEachOperator, Between, Eq, Gt, Gte, Lt, Lte, Matches, No, Operator, OperatorAnswer, Yes,
};
use crate::target::IndexSpec;
use crate::{ContextPiece, KeysetCipher, Pending, StackCipherText};

/// A declaration with an index: the ciphertext of `A`, and the term of the
/// index `I` beside it. See [`Declaration::index`].
#[derive(Clone, Copy)]
pub struct Indexed<A, I>(pub(crate) A, pub(crate) I);

impl<A, I> PrivateTrait for Indexed<A, I> {}

/// An index has no partition or bind whose value the caller gives at each
/// call. So the [`GivenPartitions`](Declaration::GivenPartitions) and the
/// [`GivenBinds`](Declaration::GivenBinds) of the declaration are those of
/// `A`.
impl<A, I> Declaration for Indexed<A, I>
where
    A: Declaration,
    I: IndexDeclaration,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = A::GivenBinds;
}

/// An index that [`index`](Declaration::index) takes: an operation that
/// derives a term of the value. The indexes are the equality index,
/// [`equality()`](crate::encrypt::equality()), and the order indexes,
/// [`ore()`](crate::encrypt::ore()), [`ope()`](crate::encrypt::ope()), and
/// [`ore_block()`](crate::encrypt::ore_block()).
///
/// The term of the index is derived from the walk of the value that the
/// ciphertext beside it reads. The term is derived under the context of a
/// term: the paths and the partitions of the declaration, and never its
/// bind.
///
/// Each index says once which operators it answers, with
/// [`OperatorAnswer`]: the same statement that the term it derives makes.
///
/// A query of the declaration sends the term that the index derives, under
/// the same paths and partitions. The query asks the index's
/// [`Supports::prepare`](crate::op::Supports::prepare) what it refuses. The
/// query does not call [`Supports::check_label`](crate::op::Supports::check_label)
/// or [`Supports::query`](crate::op::Supports::query). Those methods take a
/// [`Label`](crate::Label). The query of a field reference and the EQL
/// types call them. A query of a declaration records nothing beside its
/// term and the labels of its context. See [`segment!`](crate::segment)
/// for the text that a path segment can be.
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an index that `index(..)` takes",
    label = "`index(..)` takes an index, such as `equality()` or `ore()`",
    note = "an index derives a term of the value beside the ciphertext: `ciphertext().index(equality())`"
)]
pub trait IndexDeclaration:
    EncryptFold<GivenPartitions = (), GivenBinds = ()> + AnswersEachOperator + Clone + 'static
{
    /// The term that this index derives.
    #[doc(hidden)]
    type Term: Into<Vec<u8>> + 'static;

    /// This index as data. The [`output_key`](IndexSpec::output_key) of the data is the
    /// output key of the term: `eq` for the equality index, and `ore`,
    /// `ope`, or `ore_block` for an order index.
    #[doc(hidden)]
    fn spec(&self) -> IndexSpec;

    /// The term of what the walk staged, under the context of a term in
    /// `outer`. A value that the index refuses is refused here, before any
    /// key is requested.
    ///
    /// The method checks `outer` after the refusals of the index. A query
    /// checks `outer` before it calls this method, so a query checks
    /// `outer` twice. The query checks first to keep the order of its
    /// errors. So a context with a value missing gives the internal error
    /// before a refusal of this method. The second check passes.
    #[doc(hidden)]
    fn derive_term<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Self::Term, K>
    where
        K: 'static;
}

/// A declaration that takes an index, with [`index`](Declaration::index):
/// [`ciphertext()`](crate::encrypt::ciphertext), or a ciphertext with an
/// index.
///
/// The index goes before the path. Each path and each partition after the
/// index gives its component to the ciphertext and to the term at once. A
/// bind after the index gives its component to the ciphertext only. So the
/// term is derived under the context of the ciphertext, less its bind. An
/// index after a path would get a context that the ciphertext does not
/// have, so it does not compile.
#[diagnostic::on_unimplemented(
    message = "`{Self}` takes no index",
    label = "an index goes on `ciphertext()`, before `.path(..)`",
    note = "the index comes first: `ciphertext().index(equality()).path(..)`. A path and a partition after the index are components of the ciphertext and of the term. A bind after it is a component of the ciphertext only",
    note = "a value in the clear, a record, a sequence, a term alone, and a query take no index"
)]
pub trait TakesAnIndex: Declaration {
    /// This declaration with the index `I`. The bound of
    /// [`index`](Declaration::index) names the declaration through this
    /// type. So a declaration that takes no index gets the error of this
    /// trait alone, and no error for each operator.
    #[doc(hidden)]
    type With<I>;
}

/// A ciphertext takes an index.
impl TakesAnIndex for Ciphertext {
    type With<I> = Indexed<Self, I>;
}

/// A ciphertext with an index takes another index.
impl<A, I> TakesAnIndex for Indexed<A, I>
where
    A: TakesAnIndex,
    I: IndexDeclaration,
{
    type With<J> = Indexed<Self, J>;
}

/// A ciphertext with an index takes a path, as a ciphertext does.
impl<A, I> PathDeclaration for Indexed<A, I>
where
    A: PathDeclaration,
    I: IndexDeclaration,
{
}

/// The first segment of a path can be a label, or not, as for a
/// ciphertext.
impl<A, I, Segment> PathLabelling<Segment> for Indexed<A, I>
where
    A: PathLabelling<Segment>,
    I: IndexDeclaration,
{
}

/// A partition can follow the path of a ciphertext with an index.
impl<A, I, P> PartitionDeclaration for Path<Indexed<A, I>, P>
where
    A: PathDeclaration,
    I: IndexDeclaration,
    P: IntoPath,
{
}

/// A bind can follow the path of a ciphertext with an index. The bind is
/// in the context of the ciphertext, and never in the context of the term.
impl<A, I, P> BindDeclaration for Path<Indexed<A, I>, P>
where
    A: PathDeclaration,
    I: IndexDeclaration,
    P: IntoPath,
{
}

/// One walk, two sinks. The outputs of `A` come first, then the term.
impl<A, I> EncryptFold for Indexed<A, I>
where
    A: EncryptFold,
    I: IndexDeclaration,
{
    type StagedPlaintext = (A::StagedPlaintext, I::StagedPlaintext);
    type Sink<'s>
        = Tee<A::Sink<'s>, I::Sink<'s>>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        Tee(self.0.sink(), self.1.sink())
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        // Both sides fold under the same outer context. A refusal of
        // either side is the refusal of the call, before any key is
        // requested.
        self.0
            .fold_encrypt(staged.0, cipher, outer.clone())
            .zip(self.1.fold_encrypt(staged.1, cipher, outer))
            .try_map(|(first, second)| outputs::join(first, second))
    }
}

/// The compiler checks the value against `A` and against the index. A
/// ciphertext takes one scalar, or an `Option` of one. An index takes the
/// values that its scheme is defined over. The value is then walked once,
/// into the sinks of both.
impl<A, I, V> Encrypts<V> for Indexed<A, I>
where
    A: Encrypts<V>,
    I: Encrypts<V> + IndexDeclaration,
    V: Encrypt,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        stage_any_shape(self, value)
    }
}

/// A term opens nothing. So the declaration decrypts into what `A`
/// decrypts into.
impl<A, I, T> Decrypts<T> for Indexed<A, I>
where
    A: Decrypts<T>,
    I: IndexDeclaration,
{
}

/// `A` opens its own output, under `c`. The term is dropped and not read.
/// So a value with no term decrypts. No key is requested for the term.
impl<A, I> DecryptFold for Indexed<A, I>
where
    A: DecryptFold,
    I: IndexDeclaration,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = A::DecryptBinds;

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        self.0.fold_decrypt(encrypted, cipher, outer)
    }
}

/// The context of the field is the context of its ciphertext.
impl<A, I> FieldContext for Indexed<A, I>
where
    A: FieldContext,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        self.0.field_context(outer)
    }
}

/// A path over a ciphertext with an index is the path of a field, as a
/// path over a ciphertext is.
impl<A, I, PathLabel> UnderAFieldPath<PathLabel> for Indexed<A, I>
where
    A: UnderAFieldPath<PathLabel>,
    I: IndexDeclaration,
{
}

// =============================================================================
// The index that answers an operator
// =============================================================================

/// No index of the declaration answers the operator.
#[doc(hidden)]
#[derive(Debug)]
pub struct NoIndex;

/// The index `I` of the declaration answers the operator.
#[doc(hidden)]
#[derive(Debug)]
pub struct Found<I>(I);

/// The index of a declaration that answers `Op`: [`NoIndex`] or
/// [`Found<I>`]. Each index gives its answer to `Op` ([`OperatorAnswer`]),
/// and the answers are joined from the ciphertext outwards. Two answers
/// of `Yes` do not join ([`AddIndex`]).
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait IndexAnswering<Op>: Declaration {
    /// [`NoIndex`] or [`Found<I>`].
    type Found;
    /// The index that answers `Op`, if one does.
    fn found(self) -> Self::Found;
}

/// The answer of the next index `I`, joined with the index found so far,
/// `F`: [`No`] keeps `F`, and [`Yes`] adds `I` to it.
#[doc(hidden)]
pub trait JoinAnswer<Op, F, I>: PrivateTrait {
    /// What was found, with `I`.
    type Joined;
    /// Join `index` to what was found.
    fn join(found: F, index: I) -> Self::Joined;
}

impl PrivateTrait for No {}
impl PrivateTrait for Yes {}

impl<Op, F, I> JoinAnswer<Op, F, I> for No {
    type Joined = F;
    fn join(found: F, _: I) -> F {
        found
    }
}

impl<Op, F, I> JoinAnswer<Op, F, I> for Yes
where
    F: AddIndex<Op, I>,
{
    type Joined = F::Added;
    fn join(found: F, index: I) -> F::Added {
        found.add(index)
    }
}

/// An index that answers `Op`, added to what was found. [`NoIndex`] has
/// this trait. So a second index that answers `Op` does not compile.
/// With two such indexes, a query of `Op` would need a choice. The choice
/// decides what the query reveals.
///
/// For `op::Eq`, a found order index has it for a second order index too,
/// and keeps the first. Two order indexes of an integer both answer `op::Eq`, and
/// [`OneOrderIndex`] already refuses the pair. So the compiler gives one
/// error for them, and not a second one for `op::Eq`.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "two indexes of this declaration answer `{Op}`",
    label = "a declaration has at most one index for each operator",
    note = "`{I}` answers `{Op}`, and an index before it does too: remove one of the two"
)]
pub trait AddIndex<Op, I>: PrivateTrait {
    /// What was found, with `I`.
    type Added;
    /// Add `index`.
    fn add(self, index: I) -> Self::Added;
}

impl PrivateTrait for NoIndex {}
impl<I> PrivateTrait for Found<I> {}

impl<Op, I> AddIndex<Op, I> for NoIndex {
    type Added = Found<I>;
    fn add(self, index: I) -> Found<I> {
        Found(index)
    }
}

/// The second of two order indexes, in the search for `op::Eq` only.
/// [`OneOrderIndex`] refuses the pair, so this is never the index of a
/// declaration that compiles.
///
/// The impl is for every found index, and its bound names the pair. So an
/// error for another pair names no impl that the developer could match.
#[diagnostic::do_not_recommend]
impl<F, I> AddIndex<Eq, I> for Found<F>
where
    F: OrderIndexBefore<I>,
{
    type Added = Self;
    fn add(self, _: I) -> Self {
        self
    }
}

/// An order index, found before the order index `I`. Only this module
/// implements the trait.
#[doc(hidden)]
pub trait OrderIndexBefore<I> {}

impl<S, T, S2, T2> OrderIndexBefore<OrderIndex<S2, T2>> for OrderIndex<S, T> {}

/// The index that the search found: implemented for [`Found<I>`] only. So
/// a query of an operator that no index of the declaration answers does
/// not compile.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "no index of this declaration answers `{Op}`",
    label = "this declaration has no `query::<{Op}>()`",
    note = "add an index that answers `{Op}` with `ciphertext().index(..)`: the equality index, `equality()`, answers `op::Eq`. An order index, `ore()`, `ope()`, or `ore_block()`, answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`, and `op::Eq` when its type is not text"
)]
pub trait FoundIndex<Op>: PrivateTrait {
    /// The index that answers `Op`.
    type Index;
    /// The index.
    fn index(self) -> Self::Index;
}

impl<Op, I> FoundIndex<Op> for Found<I> {
    type Index = I;
    fn index(self) -> I {
        self.0
    }
}

/// A ciphertext has no index.
impl<Op> IndexAnswering<Op> for Ciphertext {
    type Found = NoIndex;
    fn found(self) -> NoIndex {
        NoIndex
    }
}

/// The search of `A` for `Op`, joined with the answer of `I`.
impl<Op, A, I> IndexAnswering<Op> for Indexed<A, I>
where
    Op: Operator,
    A: IndexAnswering<Op>,
    I: IndexDeclaration + OperatorAnswer<Op>,
    <I as OperatorAnswer<Op>>::Answer: JoinAnswer<Op, A::Found, I>,
{
    type Found = <<I as OperatorAnswer<Op>>::Answer as JoinAnswer<Op, A::Found, I>>::Joined;
    fn found(self) -> Self::Found {
        <<I as OperatorAnswer<Op>>::Answer as JoinAnswer<Op, A::Found, I>>::join(
            self.0.found(),
            self.1,
        )
    }
}

/// A path does not change what the indexes answer.
impl<Op, A, P> IndexAnswering<Op> for Path<A, P>
where
    A: IndexAnswering<Op>,
    P: IntoPath,
{
    type Found = A::Found;
    fn found(self) -> A::Found {
        self.0.found()
    }
}

/// A partition does not change what the indexes answer.
impl<Op, A, P> IndexAnswering<Op> for Partition<A, P>
where
    A: IndexAnswering<Op>,
    Self: Declaration,
    P: IntoPartition,
{
    type Found = A::Found;
    fn found(self) -> A::Found {
        self.0.found()
    }
}

/// A bind does not change what the indexes answer.
impl<Op, A, B> IndexAnswering<Op> for Bind<A, B>
where
    A: IndexAnswering<Op>,
    Self: Declaration,
    B: IntoBind,
{
    type Found = A::Found;
    fn found(self) -> A::Found {
        self.0.found()
    }
}

/// A declaration with at most one index for each operator that an index
/// answers: the bound of [`index`](Declaration::index).
///
/// The bound lists the operators that [`OperatorAnswer`] covers. The JSON
/// index alone answers the JSON operators. A declaration does not take
/// the JSON index yet.
///
/// The orderings are one bound, [`OneOrderIndex`]. Each order index answers
/// all five, so two order indexes break the rule for each of them. One
/// bound gives the developer one error for that mistake, and not five.
///
/// The compiler reports a second index for `op::Eq` with the message of
/// [`AddIndex`]. It reports two order indexes with the message of this
/// trait: the impl of [`OneOrderIndex`] is not recommended, so the
/// compiler names the bound that the impl is for.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "two indexes of this declaration answer the ordering operators",
    label = "a declaration has at most one index for each operator",
    note = "a declaration takes one of `ore()`, `ope()`, and `ore_block()`: each is an index for `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`"
)]
pub trait OneIndexForEachOperator {}

impl<D> OneIndexForEachOperator for D where
    D: IndexAnswering<Eq> + IndexAnswering<Matches> + OneOrderIndex
{
}

/// A declaration with at most one index for each ordering operator:
/// `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`. A part of
/// [`OneIndexForEachOperator`], whose text the compiler reports when this
/// trait is not implemented.
#[doc(hidden)]
pub trait OneOrderIndex:
    IndexAnswering<Lt>
    + IndexAnswering<Lte>
    + IndexAnswering<Gt>
    + IndexAnswering<Gte>
    + IndexAnswering<Between>
{
}

// The compiler does not go on to the bound of each operator inside this
// impl. So two order indexes give one error, and not one for each
// operator.
#[diagnostic::do_not_recommend]
impl<D> OneOrderIndex for D where
    D: IndexAnswering<Lt>
        + IndexAnswering<Lte>
        + IndexAnswering<Gt>
        + IndexAnswering<Gte>
        + IndexAnswering<Between>
{
}
