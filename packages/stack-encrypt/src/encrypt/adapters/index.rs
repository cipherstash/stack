//! The [`Indexed`] adapter, and the search for the index that answers an
//! operator.

use std::marker::PhantomData;

use recipher_aead::plaintext::{MaybeNull, NeverNull, Tee};
use recipher_aead::{Encrypt, Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{IntoBind, IntoPartition, IntoPath, OuterContext};
use crate::decrypt::{DecryptFold, Decrypts};
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use crate::dynamic::{DynamicDeclaration, DynamicIndex, NotDynamic};
use crate::encrypt::record::{FieldContext, UnderAFieldPath};
use crate::encrypt::traits::{stage_any_shape, StageError};
#[cfg(feature = "dynamic")]
use crate::encrypt::StatedPlaintext;
use crate::encrypt::{
    outputs, Bind, BindDeclaration, Ciphertext, Declaration, EncryptFold, Encrypts, OrderIndex,
    Partition, PartitionDeclaration, Path, PathDeclaration, PathLabelling, StatedKind,
};
use crate::op::{
    AnswersEachOperator, Between, Eq, Gt, Gte, Lt, Lte, Matches, No, Operator, OperatorAnswer, Yes,
};
use crate::target::IndexSpec;
use crate::{ContextPiece, Equality, KeysetCipher, Pending, StackCipherText};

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

    /// The data of `A`, with this index after the indexes of `A`.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(self, outer: OuterContext) -> Result<DynamicDeclaration, NotDynamic> {
        let Self(inside, index) = self;
        let index = index.to_dynamic_index().ok_or(NotDynamic::Kind)?;
        inside
            .to_dynamic(outer)
            .and_then(|data| data.with_index(index))
    }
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
    label = "`index(..)` takes an index, such as `equality()`, `ore()`, or `matching()`",
    note = "an index derives a term of the value beside the ciphertext: `ciphertext().index(equality())`"
)]
pub trait IndexDeclaration:
    EncryptFold<GivenPartitions = (), GivenBinds = ()> + AnswersEachOperator + Clone + 'static
{
    /// The term that this index derives, as its own type. A typed output
    /// lists it. A stored tree writes its bytes, from the conversion into a
    /// `Vec<u8>` of the term type.
    #[doc(hidden)]
    type Term: crate::output::Term + Into<Vec<u8>>;

    /// The item of this index in the terms of a typed output: the term, or
    /// an `Option` of it. `NULLNESS` is the nullness of the stated
    /// plaintext.
    ///
    /// An order index and the match index derive no term for a null. So
    /// their item is an `Option` when the plaintext can be null
    /// ([`MaybeNull`]), and the term when it is never null ([`NeverNull`]).
    /// The tree of the same value stores no term for that null. The
    /// equality index derives a term for a null too, so its item is the
    /// term under both.
    #[doc(hidden)]
    type OutputTerm<NULLNESS: Nullness>: crate::output::MaybeTerm;

    /// The sink of this index in a declaration whose plaintext is
    /// `PLAINTEXT`.
    ///
    /// An order index and the match index refuse a null when `PLAINTEXT`
    /// is never null, as `wrong_type`. A record reports it as `field_type`. The
    /// other indexes return their [`sink`](EncryptFold::sink).
    #[doc(hidden)]
    fn sink_for<PLAINTEXT: StatedKind>(&self) -> Self::Sink<'_> {
        self.sink()
    }

    /// This index as data. The [`output_key`](IndexSpec::output_key) of the data is the
    /// output key of the term: `eq` for the equality index, and `ore`,
    /// `ope`, or `ore_block` for an order index.
    #[doc(hidden)]
    fn spec(&self) -> IndexSpec;

    /// This index as an index of a dynamic declaration, with every option of
    /// this index, and the kind of an order index. `None` when the data has
    /// no form for it.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    #[doc(hidden)]
    fn to_dynamic_index(&self) -> Option<DynamicIndex>;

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

    /// The item of what the walk staged in the terms of a typed output,
    /// under the context of a term in `outer`. As
    /// [`derive_term`](Self::derive_term), but under a plaintext that can
    /// be null, a null that has no term gives `None`. The tree of the same
    /// value stores no term for it.
    ///
    /// Under a plaintext that is never null, the sink of
    /// [`sink_for`](Self::sink_for) has refused the null already.
    #[doc(hidden)]
    fn derive_output_term<'a, NULLNESS, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Self::OutputTerm<NULLNESS>, K>
    where
        NULLNESS: Nullness,
        K: 'static;
}

/// Whether a plaintext can be null: [`NeverNull`] or [`MaybeNull`]. The
/// nullness gives the item of an index that derives no term for a null.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait Nullness: PrivateTrait + 'static {
    /// Whether the plaintext can be null: `false` for [`NeverNull`], and
    /// `true` for [`MaybeNull`].
    const NULLABLE: bool;

    /// The item of a term `TERM` under this nullness: `TERM`, or
    /// `Option<TERM>`.
    type Item<TERM: crate::output::Term>: crate::output::MaybeTerm;

    /// `term` as an item, or `None` when a term is missing. A plaintext
    /// that is never null has no item without its term.
    fn item<TERM: crate::output::Term>(term: Option<TERM>) -> Option<Self::Item<TERM>>;

    /// The term of `item`, or `None` for the item of a null.
    fn term<TERM: crate::output::Term>(item: Self::Item<TERM>) -> Option<TERM>;
}

impl PrivateTrait for NeverNull {}

impl PrivateTrait for MaybeNull {}

/// A plaintext that is never null: the item is the term.
impl Nullness for NeverNull {
    const NULLABLE: bool = false;

    type Item<TERM: crate::output::Term> = TERM;

    fn item<TERM: crate::output::Term>(term: Option<TERM>) -> Option<TERM> {
        term
    }

    fn term<TERM: crate::output::Term>(item: TERM) -> Option<TERM> {
        Some(item)
    }
}

/// A plaintext that can be null: the item is an `Option` of the term.
impl Nullness for MaybeNull {
    const NULLABLE: bool = true;

    type Item<TERM: crate::output::Term> = Option<TERM>;

    fn item<TERM: crate::output::Term>(term: Option<TERM>) -> Option<Option<TERM>> {
        Some(term)
    }

    fn term<TERM: crate::output::Term>(item: Option<TERM>) -> Option<TERM> {
        item
    }
}

/// The plaintext of a declaration whose plaintext was `PLAINTEXT`, with
/// the index `Self` added.
///
/// The equality index takes a plaintext of any kind, so the plaintext stays
/// `PLAINTEXT`. An order index over `T` takes `T` or `Option<T>`, and nothing else.
/// The match index takes `String` or `Option<String>`. Where nothing is
/// stated ([`Unstated`]), an order index or the match index states its own
/// type. So the plaintext of `ciphertext().index(ore::<u32>())` is `u32`,
/// and never a null.
///
/// Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the index `{Self}` does not take the stated plaintext `{PLAINTEXT}`",
    label = "the declaration states `{PLAINTEXT}` as its plaintext",
    note = "an order index over `T` takes a plaintext of `T` or `Option<T>`: `ciphertext().of::<Option<u32>>().index(ore::<u32>())`",
    note = "the match index takes a plaintext of `String` or `Option<String>`",
    note = "the equality index takes a plaintext of any kind"
)]
pub trait IndexPlaintext<PLAINTEXT>: PrivateTrait<IndexPlaintextOf<PLAINTEXT>> {
    /// The plaintext of the declaration with this index.
    type Plaintext: StatedKind;
}

/// The answer of [`IndexPlaintext`] for a plaintext that is known only when
/// the code runs.
///
/// The compiler asks `IndexPlaintext` for one type. This trait asks it for
/// each type that the index has an impl for. So an index takes a stated
/// plaintext here only when it takes the type of that plaintext in a static
/// declaration. Each impl is beside the impls of `IndexPlaintext`.
#[cfg(feature = "dynamic")]
pub(crate) trait IndexStatedPlaintext {
    /// The plaintext of a declaration of `stated` with this index added.
    /// `None` when the index does not take `stated`.
    fn plaintext_with(stated: StatedPlaintext) -> Option<StatedPlaintext>;
}

/// The plaintext of a declaration of `PLAINTEXT` with `INDEX` added, when
/// `stated` is what the type `PLAINTEXT` states. `None` otherwise.
#[cfg(feature = "dynamic")]
pub(crate) fn plaintext_of_type_with<INDEX, PLAINTEXT>(
    stated: StatedPlaintext,
) -> Option<StatedPlaintext>
where
    INDEX: IndexPlaintext<PLAINTEXT>,
    PLAINTEXT: StatedKind,
{
    (stated == StatedPlaintext::of::<PLAINTEXT>()).then(StatedPlaintext::of::<INDEX::Plaintext>)
}

/// The index `Self` takes the value `VALUE` in a declaration whose
/// plaintext is `PLAINTEXT`. A value that `Self` takes alone is taken under
/// every plaintext. An order index and the match index take an `Option` of
/// such a value only when `PLAINTEXT` is an `Option`.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait TakesValue<VALUE, PLAINTEXT>: PrivateTrait<TakesValueOf<(VALUE, PLAINTEXT)>> {}

/// The parameter of [`PrivateTrait`] for [`IndexPlaintext`], over the
/// parameter `PLAINTEXT` of the trait.
///
/// An impl of `IndexPlaintext` can be for every plaintext of some kind. So
/// the impl of `PrivateTrait` beside it is too. With this parameter, that
/// impl gives a type nothing that another trait takes.
pub struct IndexPlaintextOf<PLAINTEXT>(PhantomData<fn() -> PLAINTEXT>);

/// The parameter of [`PrivateTrait`] for [`TakesValue`], over the
/// parameters of the trait. See [`IndexPlaintextOf`].
pub struct TakesValueOf<PARAMETERS>(PhantomData<fn() -> PARAMETERS>);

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
    label = "this declaration takes no index. An index goes on `ciphertext()`, before `.path(..)`",
    note = "a ciphertext takes the index first: `ciphertext().index(equality()).path(..)`. A path and a partition after the index are components of the ciphertext and of the term. A bind after it is a component of the ciphertext only",
    note = "a value in the clear, a JSON document, a record, a sequence, a term alone, and a query take no index"
)]
pub trait TakesAnIndex: Declaration {
    /// This declaration with the index `I`. The bound of
    /// [`index`](Declaration::index) names the declaration through this
    /// type. So a declaration that takes no index gets the error of this
    /// trait alone, and no error for each operator.
    #[doc(hidden)]
    type With<I>;

    /// The plaintext that this declaration states. Each index that
    /// [`index`](Declaration::index) adds takes this plaintext
    /// ([`IndexPlaintext`]).
    #[doc(hidden)]
    type Plaintext: StatedKind;
}

/// A ciphertext takes an index. Its plaintext is the plaintext that it
/// states.
impl<T: StatedKind> TakesAnIndex for Ciphertext<T> {
    type With<I> = Indexed<Self, I>;
    type Plaintext = T;
}

/// A ciphertext with an index takes another index. Its plaintext is the
/// plaintext of `A`, with the index `I` ([`IndexPlaintext`]).
impl<A, I> TakesAnIndex for Indexed<A, I>
where
    A: TakesAnIndex,
    I: IndexDeclaration + IndexPlaintext<A::Plaintext>,
{
    type With<J> = Indexed<Self, J>;
    type Plaintext = I::Plaintext;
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
    A: EncryptFold + TakesAnIndex,
    I: IndexDeclaration + IndexPlaintext<A::Plaintext>,
{
    type StagedPlaintext = (A::StagedPlaintext, I::StagedPlaintext);
    type Sink<'s>
        = Tee<A::Sink<'s>, I::Sink<'s>>
    where
        Self: 's;

    /// The index refuses a null when the plaintext of the declaration is
    /// never null ([`IndexDeclaration::sink_for`]).
    fn sink(&self) -> Self::Sink<'_> {
        Tee(self.0.sink(), self.1.sink_for::<I::Plaintext>())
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
/// values that its scheme is defined over ([`TakesValue`]). An order index
/// or the match index takes an `Option` only when the plaintext of the
/// declaration is an `Option`. The value is then walked once, into the
/// sinks of both.
impl<A, I, V> Encrypts<V> for Indexed<A, I>
where
    A: Encrypts<V> + TakesAnIndex,
    I: IndexDeclaration + IndexPlaintext<A::Plaintext> + TakesValue<V, I::Plaintext>,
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
    type Opened = A::Opened;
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

/// Two indexes of the declaration answer the operator: `F`, then `I`. The
/// bound of [`index`](Declaration::index) refuses the second one. So no
/// declaration that compiles has this search.
#[doc(hidden)]
#[derive(Debug)]
pub struct FoundTwice<F, I>(PhantomData<fn() -> (F, I)>);

/// The index of a declaration that answers `Op`: [`NoIndex`],
/// [`Found<I>`], or [`FoundTwice`]. Each index gives its answer to `Op`
/// ([`OperatorAnswer`]), and the answers are joined from the ciphertext
/// outwards ([`AddIndex`]).
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait IndexAnswering<Op>: Declaration {
    /// [`NoIndex`], [`Found<I>`], or [`FoundTwice`].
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

/// An index that answers `Op`, added to what was found. The first one is
/// [`Found`], and a second one gives [`FoundTwice`].
///
/// The join always succeeds. The bound of [`index`](Declaration::index)
/// checks the index that it adds, with [`TakesIndex`]. So the compiler
/// reports a second index once, at the call that adds it. Each index
/// after it joins, and the compiler does not report the mistake again.
#[doc(hidden)]
pub trait AddIndex<Op, I>: PrivateTrait {
    /// What was found, with `I`.
    type Added;
    /// Add `index`.
    fn add(self, index: I) -> Self::Added;
}

impl PrivateTrait for NoIndex {}
impl<I> PrivateTrait for Found<I> {}
impl<F, I> PrivateTrait for FoundTwice<F, I> {}

impl<Op, I> AddIndex<Op, I> for NoIndex {
    type Added = Found<I>;
    fn add(self, index: I) -> Found<I> {
        Found(index)
    }
}

impl<Op, F, I> AddIndex<Op, I> for Found<F> {
    type Added = FoundTwice<F, I>;
    fn add(self, _: I) -> FoundTwice<F, I> {
        FoundTwice(PhantomData)
    }
}

impl<Op, F, G, I> AddIndex<Op, I> for FoundTwice<F, G> {
    type Added = Self;
    fn add(self, _: I) -> Self {
        self
    }
}

/// The last index of a declaration answers `Op` alone: it does not answer
/// `Op`, or no index before it does. The bound of
/// [`index`](Declaration::index) checks each index that it adds, so the
/// indexes before the last one were checked when each was added.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait LastIndexAlone<Op>: PrivateTrait {}

/// A ciphertext has no index.
impl<T: StatedKind, Op> LastIndexAlone<Op> for Ciphertext<T> {}

/// What `A` found for `Op` takes the answer of `I`.
impl<Op, A, I> LastIndexAlone<Op> for Indexed<A, I>
where
    Op: Operator,
    A: IndexAnswering<Op>,
    I: IndexDeclaration + OperatorAnswer<Op>,
    <I as OperatorAnswer<Op>>::Answer: AnswerBeside<Op, A::Found, I>,
{
}

/// The answer of the last index `I` to `Op`, beside `F`, what was found
/// before it. [`No`] goes beside any index. [`Yes`] asks `F` to take `I`
/// ([`TakesIndex`]).
#[doc(hidden)]
pub trait AnswerBeside<Op, F, I>: PrivateTrait {}

impl<Op, F, I> AnswerBeside<Op, F, I> for No {}

impl<Op, F, I> AnswerBeside<Op, F, I> for Yes where F: TakesIndex<Op, I> {}

/// What was found for `Op` takes the index `I`. `I` answers `Op` too.
///
/// Each pair of indexes that both answer an operator has an impl here.
/// The bound of each impl says what is wrong, so the compiler gives its
/// text. A pair with no impl gets the text of this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "two indexes of this declaration answer `{Op}`",
    label = "a declaration has at most one index for each operator",
    note = "`{I}` answers `{Op}`, and an index before it does too: remove one of the two"
)]
pub trait TakesIndex<Op, I>: PrivateTrait {}

/// The first index that answers `Op`.
impl<Op, I> TakesIndex<Op, I> for NoIndex {}

/// The compiler reported the second index already, at the call that
/// added it.
impl<Op, F, G, I> TakesIndex<Op, I> for FoundTwice<F, G> {}

/// Two equality indexes.
impl<Op> TakesIndex<Op, Equality> for Found<Equality> where Equality: TwoIndexes<Op, Equality> {}

/// Two order indexes, in the search for `op::Eq` only. [`OneOrderIndex`]
/// refuses the pair. So the compiler gives one error for them, and not a
/// second one for `op::Eq`.
impl<S, T, S2, T2> TakesIndex<Eq, OrderIndex<S2, T2>> for Found<OrderIndex<S, T>> {}

/// The equality index, then an order index that answers `op::Eq`.
impl<S, T> TakesIndex<Eq, OrderIndex<S, T>> for Found<Equality> where T: TakesEqualityBeside {}

/// An order index that answers `op::Eq`, then the equality index.
impl<S, T> TakesIndex<Eq, Equality> for Found<OrderIndex<S, T>> where T: TakesEqualityBeside {}

/// Two indexes of one kind that both answer `Op`. No type implements
/// this trait, so the compiler gives its text.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "two indexes of this declaration answer `{Op}`",
    label = "a declaration has at most one index for each operator",
    note = "`{I}` answers `{Op}`, and an index before it does too: remove one of the two"
)]
pub trait TwoIndexes<Op, I>: PrivateTrait {}

/// An order index over `Self`, beside the equality index. No type
/// implements this trait. [`TakesIndex`] asks for it only when the order
/// index answers `op::Eq`, and so for every type except text. Then the
/// equality index is a second index for `op::Eq`. The compiler gives the
/// text of this trait, and the text names the type.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "an order index of `{Self}` is an index for `op::Eq` too, so this declaration takes no `equality()`",
    label = "the order index of `{Self}` is an index for `op::Eq`, as `equality()` is",
    note = "an order index of every type but text is an index for `op::Eq`: equal order terms mean equal equality terms",
    note = "remove `equality()`: `query::<op::Eq>()` uses the order index",
    note = "only an order index of text takes `equality()` beside it: its terms fold case and accents"
)]
pub trait TakesEqualityBeside: PrivateTrait {}

/// The index that the search found: implemented for [`Found<I>`] only. So
/// a query of an operator that no index of the declaration answers does
/// not compile.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "no index of this declaration answers `{Op}`",
    label = "this declaration has no `query::<{Op}>()`",
    note = "an index goes on a ciphertext, with `ciphertext().index(..)`: the equality index, `equality()`, answers `op::Eq`. An order index, `ore()`, `ope()`, or `ore_block()`, answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`, and `op::Eq` when its type is not text. The match index, `matching()`, answers `op::Matches`",
    note = "a value in the clear, a JSON document, and a record take no index"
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
impl<T: StatedKind, Op> IndexAnswering<Op> for Ciphertext<T> {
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

/// The last index of a declaration answers no operator that an index
/// before it answers: the bound of [`index`](Declaration::index).
///
/// The bound checks the index that `index` adds, and not the indexes
/// before it. Each of those was checked by the call that added it. So the
/// compiler reports a mistake once, at that call, and not again at each
/// call after it.
///
/// The bound lists the operators that [`OperatorAnswer`] covers. The JSON
/// index alone answers the JSON operators. A declaration does not take
/// the JSON index yet.
///
/// The orderings are one bound, [`OneOrderIndex`]. Each order index answers
/// all five, so two order indexes break the rule for each of them. One
/// bound gives the developer one error for that mistake, and not five.
///
/// The compiler reports two equality indexes, or two match indexes, with
/// the message of [`TwoIndexes`]. It reports the equality index beside an order index of
/// a type other than text with the message of [`TakesEqualityBeside`]. It
/// reports two order indexes with the message of this trait. The impl of [`OneOrderIndex`] is not
/// recommended, so the compiler names the bound of that impl.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "two indexes of this declaration answer the ordering operators",
    label = "a declaration has at most one index for each operator",
    note = "a declaration takes one of `ore()`, `ope()`, and `ore_block()`: each is an index for `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`"
)]
pub trait OneIndexForEachOperator {}

impl<D> OneIndexForEachOperator for D where
    D: LastIndexAlone<Eq> + LastIndexAlone<Matches> + OneOrderIndex
{
}

/// The last index of a declaration answers no ordering operator that an
/// index before it answers: `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and
/// `op::Between`. A part of [`OneIndexForEachOperator`], whose text the
/// compiler reports when this trait is not implemented.
#[doc(hidden)]
pub trait OneOrderIndex:
    LastIndexAlone<Lt>
    + LastIndexAlone<Lte>
    + LastIndexAlone<Gt>
    + LastIndexAlone<Gte>
    + LastIndexAlone<Between>
{
}

// The compiler does not go on to the bound of each operator inside this
// impl. So two order indexes give one error, and not one for each
// operator.
#[diagnostic::do_not_recommend]
impl<D> OneOrderIndex for D where
    D: LastIndexAlone<Lt>
        + LastIndexAlone<Lte>
        + LastIndexAlone<Gt>
        + LastIndexAlone<Gte>
        + LastIndexAlone<Between>
{
}

#[cfg(all(test, feature = "dynamic"))]
pub(super) mod tests {
    use super::*;
    use crate::encrypt::{MatchIndex, Unstated};
    use crate::value::{Date, Decimal, Timestamp};

    /// Whether `INDEX` implements `IndexPlaintext<PLAINTEXT>`, as the
    /// constant `ANSWER`. Both types must be concrete.
    ///
    /// The compiler uses the constant of the type when the impl exists.
    /// Otherwise it uses the constant of [`TakesNot`].
    pub(crate) struct Takes<INDEX, PLAINTEXT>(PhantomData<(INDEX, PLAINTEXT)>);

    pub(crate) trait TakesNot {
        const ANSWER: bool = false;
    }

    impl<INDEX, PLAINTEXT> TakesNot for Takes<INDEX, PLAINTEXT> {}

    impl<INDEX, PLAINTEXT> Takes<INDEX, PLAINTEXT>
    where
        INDEX: IndexPlaintext<PLAINTEXT>,
    {
        pub(crate) const ANSWER: bool = true;
    }

    /// The name of each plaintext in the list, what `$index` says of it when
    /// the code runs, and what the compiler says of it.
    macro_rules! answers {
        ($index:ty, [$($plaintext:ty),* $(,)?]) => {
            vec![$(
                answers!(@one $index, $plaintext),
                answers!(@one $index, Option<$plaintext>),
            )*]
        };
        (@one $index:ty, $plaintext:ty) => {{
            let stated = StatedPlaintext::of::<$plaintext>();
            (
                stringify!($plaintext),
                <$index>::plaintext_with(stated),
                <Takes<$index, $plaintext>>::ANSWER.then_some(stated),
            )
        }};
        ($index:ty) => {
            answers!(
                $index,
                [
                    bool, i8, i16, u16, i32, u32, i64, u64, i128, u128, f32, f64, String,
                    Vec<u8>, Date, Timestamp, Decimal,
                ]
            )
        };
    }

    mod given_a_stated_plaintext {
        use super::*;

        #[test]
        fn is_taken_when_the_code_runs_exactly_when_it_compiles() {
            let indexes = [
                ("equality", answers!(Equality)),
                ("matching", answers!(MatchIndex)),
            ];

            for (index, answers) in indexes {
                for (plaintext, when_it_runs, when_it_compiles) in answers {
                    assert_eq!(
                        when_it_runs, when_it_compiles,
                        "`{index}` should take `{plaintext}` exactly when it compiles"
                    );
                }
            }
        }
    }

    mod given_no_stated_plaintext {
        use super::*;

        #[test]
        fn is_text_that_is_never_null_with_the_match_index() {
            assert_eq!(
                <MatchIndex>::plaintext_with(StatedPlaintext::of::<Unstated>()),
                Some(StatedPlaintext::of::<String>()),
                "the match index should state `String`"
            );
        }

        #[test]
        fn stays_unstated_with_the_equality_index() {
            assert_eq!(
                Equality::plaintext_with(StatedPlaintext::of::<Unstated>()),
                Some(StatedPlaintext::of::<Unstated>()),
                "the equality index should state no plaintext"
            );
        }
    }
}
