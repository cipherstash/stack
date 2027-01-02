//! The impls of the traits of [`encrypt`](crate::encrypt) for
//! [`MatchIndex`]: its sink, what it stages, and its fold. Each impl for
//! `MatchIndex` is for the index in every state of its options. Each impl
//! for [`MatchIndexUnder`] calls the impl for its `MatchIndex`. Only the
//! type of the terms differs.

use recipher_aead::plaintext::__private::discard_one;
use recipher_aead::plaintext::{
    Checked, FixedType, Location, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull, TakesScalar,
};
use vitaminc_prf::IntoPrfContext as _;

use super::{
    MatchConfig, MatchIndex, MatchIndexUnder, MatchOptions, MatchTerms, MatchVerifier,
    TokenizedText,
};
use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use crate::dynamic::DynamicIndex;
use crate::encrypt::adapters::{
    Found, IndexDeclaration, IndexPlaintext, IndexPlaintextOf, Nullness, TakesIndex, TakesValue,
    TakesValueOf, TwoIndexes,
};
use crate::encrypt::operations::{not_a_scalar, wrong_type};
use crate::encrypt::traits::{stage_any_shape, StageError};
#[cfg(feature = "dynamic")]
use crate::encrypt::{
    adapters::{plaintext_of_type_with, IndexStatedPlaintext},
    StatedPlaintext,
};
use crate::encrypt::{
    outputs, Declaration, ElementDeclaration, EncryptFold, Encrypts, PartitionDeclaration, Path,
    PathDeclaration, PathLabelling, StatedKind, Unstated, WalkError,
};
use crate::error::refusal;
use crate::index::TermError;
use crate::op::{Between, Eq, Gt, Gte, Lt, Lte, Matches, No, OperatorAnswer, Yes};
use crate::target::IndexSpec;
use crate::{Encrypt, KeysetCipher, Pending, StackCipherText};

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PrivateTrait
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

/// An index has no context of its own, and takes no value from the
/// caller.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> Declaration
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A term alone takes a path, as a ciphertext does.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PathDeclaration
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

/// The first segment of a path can be a label, or not.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, Segment> PathLabelling<Segment>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

/// A term alone takes a partition after its path. A term alone takes no
/// bind: a term is never derived under a bind.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, P> PartitionDeclaration
    for Path<MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>, P>
where
    P: IntoPath,
{
}

/// The match index answers `op::Matches`, and no other operator.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> OperatorAnswer<Matches>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type Answer = Yes;
}

/// The match index answers no operator but `op::Matches`.
macro_rules! answers_no {
    ($($op:ident),+) => {$(
        impl<TOKENIZER, FILTER, BLOOM, EXPECTED> OperatorAnswer<$op> for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED> {
            type Answer = No;
        }

        impl<C> OperatorAnswer<$op> for MatchIndexUnder<C>
        where
            C: MatchConfig,
        {
            type Answer = No;
        }
    )+};
}
answers_no!(Eq, Lt, Lte, Gt, Gte, Between);

/// Two match indexes, whatever their options.
impl<Op, TOKENIZER, FILTER, BLOOM, EXPECTED, TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>
    TakesIndex<Op, MatchIndex<TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>>
    for Found<MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>>
where
    MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>:
        TwoIndexes<Op, MatchIndex<TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>>,
{
}

/// Each element of a sequence can have the match index.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> ElementDeclaration
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

impl<C> PrivateTrait for MatchIndexUnder<C> {}

/// As for `matching()`.
impl<C> Declaration for MatchIndexUnder<C>
where
    C: MatchConfig,
{
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// As for `matching()`.
impl<C> PathDeclaration for MatchIndexUnder<C> where C: MatchConfig {}

/// As for `matching()`.
impl<C, Segment> PathLabelling<Segment> for MatchIndexUnder<C> where C: MatchConfig {}

/// As for `matching()`.
impl<C, P> PartitionDeclaration for Path<MatchIndexUnder<C>, P>
where
    C: MatchConfig,
    P: IntoPath,
{
}

/// The match index answers `op::Matches`, whatever its options.
impl<C> OperatorAnswer<Matches> for MatchIndexUnder<C>
where
    C: MatchConfig,
{
    type Answer = Yes;
}

/// Two match indexes, whatever their options.
impl<Op, TOKENIZER, FILTER, BLOOM, EXPECTED, C> TakesIndex<Op, MatchIndexUnder<C>>
    for Found<MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>>
where
    C: MatchConfig,
    MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>: TwoIndexes<Op, MatchIndexUnder<C>>,
{
}

/// Two match indexes, whatever their options.
impl<Op, TOKENIZER, FILTER, BLOOM, EXPECTED, C>
    TakesIndex<Op, MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>> for Found<MatchIndexUnder<C>>
where
    C: MatchConfig,
    MatchIndexUnder<C>: TwoIndexes<Op, MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>>,
{
}

/// Two match indexes, whatever their options.
impl<Op, C, D> TakesIndex<Op, MatchIndexUnder<D>> for Found<MatchIndexUnder<C>>
where
    C: MatchConfig,
    D: MatchConfig,
    MatchIndexUnder<C>: TwoIndexes<Op, MatchIndexUnder<D>>,
{
}

/// As for `matching()`.
impl<C> ElementDeclaration for MatchIndexUnder<C> where C: MatchConfig {}

/// What the walk stages for the match index: the tokenized text, or
/// `None` for a null.
///
/// Only the sink of the match index, and the query of the index, make
/// one.
pub struct MatchStaged {
    text: Option<TokenizedText>,
    /// The prior of the index. Only the verifier of a query reads it.
    expected_tokens: Option<u32>,
}

impl MatchStaged {
    /// What a query stages: the tokens of its text, and the prior of the
    /// index.
    pub(super) fn query(text: TokenizedText, expected_tokens: Option<u32>) -> Self {
        Self {
            text: Some(text),
            expected_tokens,
        }
    }

    /// The verifier of the rows that a query finds, with a copy of the
    /// tokens of the query.
    ///
    /// The fold of the query passes the tokens to the PRF, and the PRF
    /// wipes them. So the call copies them before the fold. `None` for a
    /// null, or for a value to store.
    pub(crate) fn verifier(&self) -> Option<MatchVerifier> {
        self.text
            .as_ref()
            .and_then(|text| text.verifier(self.expected_tokens))
    }

    /// The match terms of the text that the walk staged, under the
    /// context of a term in `outer`. `None` for a null. A null has no
    /// match terms, so no key is requested for it.
    ///
    /// The walk refused every value that the index refuses. So the context
    /// is the one thing left to refuse. It is refused whatever the walk
    /// staged.
    ///
    /// `O` is the type that the terms name: the index, or the
    /// [`MatchConfig`] of the index.
    fn derive_terms<'a, K, O>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<MatchTerms<O>>, K>
    where
        K: 'static,
    {
        // The paths and the partitions. A bind is never in it.
        outer
            .checked_term()
            .map(|context| match self.text {
                Some(text) => {
                    // The view of the call shows the term's context beside
                    // the context of the ciphertext that it is stored with.
                    let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                    let prf_context = context.clone().into_prf_context();
                    cipher
                        .term(move |prf| text.into_terms(prf, &prf_context))
                        .under_context(context, stored)
                        .map(Some)
                }
                None => Pending::ready(cipher, Ok(None)),
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }

    /// The terms of a query, or of a term alone. A query takes text only,
    /// so it never stages a null. A null here is refused with an internal
    /// error.
    fn derive_term<'a, K, O>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, MatchTerms<O>, K>
    where
        K: 'static,
    {
        self.derive_terms(cipher, outer)
            .try_map(|terms| terms.ok_or_else(|| refusal::Error::Internal.into()))
    }

    /// The item of a value to store. Under a plaintext that can be null, a
    /// null has no match terms, so it gives `None`. The tree of the same
    /// value stores no terms either. Under a plaintext that is never null, the
    /// sink has refused the null already. A null there is refused with an
    /// internal error.
    fn derive_output_term<'a, NULLNESS, K, O>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, NULLNESS::Item<MatchTerms<O>>, K>
    where
        NULLNESS: Nullness,
        K: 'static,
        O: 'static,
    {
        self.derive_terms(cipher, outer)
            .try_map(|terms| NULLNESS::item(terms).ok_or_else(|| refusal::Error::Internal.into()))
    }
}

/// The sink of the match index, with the options of the index: one
/// scalar, or a null. The sink returns the tokenized text.
///
/// Every value that the index refuses stops the walk, before any key is
/// requested. On its way out, each field and each element puts its step
/// in front of the location. So the error names where the value is.
///
/// The sink of the match index in a declaration whose plaintext is never
/// null refuses a null. See [`IndexDeclaration::sink_for`].
pub struct MatchSink {
    options: MatchOptions,
    takes_null: bool,
}

/// The match index takes a scalar or a null. `checked()` returns a sink
/// that refuses every other shape when the code runs, as the sink of a
/// ciphertext does.
impl Sink for MatchSink {
    type Ok = MatchStaged;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

/// Text is tokenized as a value to store is. The sink refuses:
///
/// - The [`TermError::InvalidOptions`] of options that the index cannot
///   use, for text.
/// - The [`TermError::Normalize`] of text with no normal form.
/// - [`Unencryptable::WrongType`] for text with a logical type, or a
///   scalar of another kind. A null with a logical type is refused too,
///   such as an `undefined`. The ciphertext does not seal it as a null.
///   Its reason is
///   [`Reason::FieldType`](crate::error::refusal::Reason::FieldType), the
///   reason that a record plan gives.
///
/// [`Unencryptable::WrongType`]: recipher_aead::Unencryptable::WrongType
impl TakesScalar for MatchSink {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<MatchStaged, WalkError> {
        match (ty, value) {
            (None, Physical::Text(text)) => TokenizedText::for_storage(text, &self.options)
                .map(|text| MatchStaged {
                    text: Some(text),
                    expected_tokens: None,
                })
                .map_err(TermError::into_walk_error),
            // A null with no logical type. A host walks its null in this
            // form, and `null()` means the same.
            (None, Physical::Null) => self.null(),
            _ => Err(wrong_type()),
        }
    }
}

/// A null has no match terms. Options that the index cannot use are
/// refused for a null too, first. Then, in a declaration whose plaintext
/// is never null, the sink refuses the null as `wrong_type`.
impl TakesNull for MatchSink {
    fn null(self) -> Result<MatchStaged, WalkError> {
        let _ = self
            .options
            .validate()
            .map_err(TermError::into_walk_error)?;
        if self.takes_null {
            Ok(MatchStaged {
                text: None,
                expected_tokens: None,
            })
        } else {
            Err(wrong_type())
        }
    }

    fn typed_null(self, _: FixedType) -> Result<MatchStaged, WalkError> {
        self.null()
    }
}

/// The terms under the key `match`. A null has no match terms, so the
/// index writes no output for it.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> EncryptFold
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type StagedPlaintext = MatchStaged;
    type Sink<'s> = MatchSink;

    /// The sink of the index alone takes a null. A query takes text only,
    /// so it never stages one.
    fn sink(&self) -> MatchSink {
        MatchSink {
            options: self.options(),
            takes_null: true,
        }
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
        let output_key = self.spec().output_key();
        staged
            .derive_terms::<K, MatchIndex>(cipher, &outer)
            .map(move |terms| {
                terms.map_or_else(outputs::nothing, |terms| {
                    outputs::term(output_key, terms.into())
                })
            })
    }
}

/// The sink and the fold of its `MatchIndex`.
impl<C> EncryptFold for MatchIndexUnder<C>
where
    C: MatchConfig,
{
    type StagedPlaintext = MatchStaged;
    type Sink<'s> = MatchSink;

    fn sink(&self) -> MatchSink {
        self.index.sink()
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        self.index.fold_encrypt(staged, cipher, outer)
    }
}

/// Text that the match index takes: a `String`, a `&str`, or a `&String`.
///
/// The index tokenizes text, so it takes text and no other type. A
/// query stores its own copy of the text, and wipes it after use.
///
/// The text of the trait is the compiler's message for a value of another
/// type. Only this crate implements this trait: its supertrait
/// `PrivateTrait` is sealed.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the match index takes text, not a `{Self}`",
    label = "the match index of this declaration takes text",
    note = "the match index tokenizes text: give a `String`, a `&str`, or a `&String`",
    note = "a null has no match terms: the match index takes an `Option` only when the declaration states a plaintext that can be null: `ciphertext().of::<Option<String>>().index(matching())`"
)]
pub trait MatchText: Encrypt + PrivateTrait {
    /// The text, owned.
    fn into_text(self) -> String;
}

impl PrivateTrait for String {}

impl PrivateTrait for &str {}

impl PrivateTrait for &String {}

impl MatchText for String {
    fn into_text(self) -> String {
        self
    }
}

impl MatchText for &str {
    fn into_text(self) -> String {
        self.to_owned()
    }
}

impl MatchText for &String {
    fn into_text(self) -> String {
        self.clone()
    }
}

/// The match index takes text ([`MatchText`]).
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, V> Encrypts<V>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    V: MatchText,
{
    /// Options that the index cannot use are refused first, before the
    /// walk. The value is then not walked into the sink of the index. It
    /// is walked into a sink that stores nothing instead, so that it is
    /// wiped as a walk wipes it.
    ///
    /// The sink refuses the options too, at the first value. That is the
    /// refusal of the index beside a ciphertext, or in a record. There, the
    /// outer declaration walks the value into the sink of the index.
    fn stage(&self, value: V) -> Result<MatchStaged, StageError> {
        match self.options().validate() {
            Err(refused) => {
                discard_one(value);
                Err(StageError::of_declaration(refusal::Error::IndexRefused {
                    location: Location::default(),
                    row: None,
                    cause: refused,
                }))
            }
            Ok(_) => stage_any_shape(self, value),
        }
    }
}

/// As for `matching()`.
impl<C, V> Encrypts<V> for MatchIndexUnder<C>
where
    C: MatchConfig,
    V: MatchText,
{
    fn stage(&self, value: V) -> Result<MatchStaged, StageError> {
        self.index.stage(value)
    }
}

/// The match index tokenizes text. So it states `String` when nothing is
/// stated.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PrivateTrait<IndexPlaintextOf<Unstated>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> IndexPlaintext<Unstated>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type Plaintext = String;
}

/// The match index takes a stated `String`.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PrivateTrait<IndexPlaintextOf<String>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> IndexPlaintext<String>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type Plaintext = String;
}

/// The match index takes a stated `Option<String>`.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PrivateTrait<IndexPlaintextOf<Option<String>>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> IndexPlaintext<Option<String>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type Plaintext = Option<String>;
}

/// Each type that the match index has an impl of [`IndexPlaintext`] for.
#[cfg(feature = "dynamic")]
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> IndexStatedPlaintext
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    fn plaintext_with(stated: StatedPlaintext) -> Option<StatedPlaintext> {
        plaintext_of_type_with::<Self, Unstated>(stated)
            .or_else(|| plaintext_of_type_with::<Self, String>(stated))
            .or_else(|| plaintext_of_type_with::<Self, Option<String>>(stated))
    }
}

/// The match index takes text ([`MatchText`]) under every plaintext.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE, PLAINTEXT> TakesValue<VALUE, PLAINTEXT>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
{
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE, PLAINTEXT>
    PrivateTrait<TakesValueOf<(VALUE, PLAINTEXT)>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
{
}

/// Under a plaintext of `Option<String>`, the match index takes an
/// `Option` of text.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE> TakesValue<Option<VALUE>, Option<String>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
{
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE>
    PrivateTrait<TakesValueOf<(Option<VALUE>, Option<String>)>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
{
}

/// Under a plaintext of `Option<String>`, the match index takes a
/// reference to an `Option` of text.
impl<'a, TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE> TakesValue<&'a Option<VALUE>, Option<String>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
    &'a Option<VALUE>: Encrypt,
{
}

impl<'a, TOKENIZER, FILTER, BLOOM, EXPECTED, VALUE>
    PrivateTrait<TakesValueOf<(&'a Option<VALUE>, Option<String>)>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    VALUE: MatchText,
    &'a Option<VALUE>: Encrypt,
{
}

/// As for `matching()`.
impl<C> PrivateTrait<IndexPlaintextOf<Unstated>> for MatchIndexUnder<C> {}

impl<C> IndexPlaintext<Unstated> for MatchIndexUnder<C> {
    type Plaintext = String;
}

impl<C> PrivateTrait<IndexPlaintextOf<String>> for MatchIndexUnder<C> {}

impl<C> IndexPlaintext<String> for MatchIndexUnder<C> {
    type Plaintext = String;
}

impl<C> PrivateTrait<IndexPlaintextOf<Option<String>>> for MatchIndexUnder<C> {}

impl<C> IndexPlaintext<Option<String>> for MatchIndexUnder<C> {
    type Plaintext = Option<String>;
}

/// As for `matching()`.
impl<C, VALUE: MatchText, PLAINTEXT> TakesValue<VALUE, PLAINTEXT> for MatchIndexUnder<C> {}

impl<C, VALUE: MatchText, PLAINTEXT> PrivateTrait<TakesValueOf<(VALUE, PLAINTEXT)>>
    for MatchIndexUnder<C>
{
}

impl<C, VALUE: MatchText> TakesValue<Option<VALUE>, Option<String>> for MatchIndexUnder<C> {}

impl<C, VALUE: MatchText> PrivateTrait<TakesValueOf<(Option<VALUE>, Option<String>)>>
    for MatchIndexUnder<C>
{
}

impl<'a, C, VALUE> TakesValue<&'a Option<VALUE>, Option<String>> for MatchIndexUnder<C>
where
    VALUE: MatchText,
    &'a Option<VALUE>: Encrypt,
{
}

impl<'a, C, VALUE> PrivateTrait<TakesValueOf<(&'a Option<VALUE>, Option<String>)>>
    for MatchIndexUnder<C>
where
    VALUE: MatchText,
    &'a Option<VALUE>: Encrypt,
{
}

/// The terms are the frozen encoding of [`MatchTerms`]: each position as a
/// little-endian `u16`, sorted. Their options are the options of the
/// index, a value, so the type of the terms names the index and not a
/// [`MatchConfig`]. In every state of the options, the terms are
/// `MatchTerms<MatchIndex>`, the terms of `matching()`. The terms of
/// [`MatchIndexUnder`] name its `MatchConfig`.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> IndexDeclaration
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    type Term = MatchTerms<MatchIndex>;
    type OutputTerm<NULLNESS: Nullness> = NULLNESS::Item<MatchTerms<MatchIndex>>;

    /// The sink refuses a null when `PLAINTEXT` is never null.
    fn sink_for<PLAINTEXT: StatedKind>(&self) -> MatchSink {
        MatchSink {
            options: self.options(),
            takes_null: PLAINTEXT::NULLABLE,
        }
    }

    fn spec(&self) -> IndexSpec {
        IndexSpec::Match(self.options())
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic_index(&self) -> Option<DynamicIndex> {
        Some(DynamicIndex::Matching(self.clone().into_fixed()))
    }

    /// The terms of [`MatchStaged::derive_term`].
    fn derive_term<'a, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, MatchTerms<MatchIndex>, K>
    where
        K: 'static,
    {
        staged.derive_term(cipher, outer)
    }

    /// The item of [`MatchStaged::derive_output_term`].
    fn derive_output_term<'a, NULLNESS, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, NULLNESS::Item<MatchTerms<MatchIndex>>, K>
    where
        NULLNESS: Nullness,
        K: 'static,
    {
        staged.derive_output_term::<NULLNESS, _, _>(cipher, outer)
    }
}

/// The terms of its `MatchIndex`, as `MatchTerms<C>`. Their bytes
/// are the bytes of the terms of `matching()` with the options of `C`.
/// The data of the index is the data of that index too.
impl<C> IndexDeclaration for MatchIndexUnder<C>
where
    C: MatchConfig,
{
    type Term = MatchTerms<C>;
    type OutputTerm<NULLNESS: Nullness> = NULLNESS::Item<MatchTerms<C>>;

    fn sink_for<PLAINTEXT: StatedKind>(&self) -> MatchSink {
        self.index.sink_for::<PLAINTEXT>()
    }

    fn spec(&self) -> IndexSpec {
        self.index.spec()
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic_index(&self) -> Option<DynamicIndex> {
        self.index.to_dynamic_index()
    }

    fn derive_term<'a, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, MatchTerms<C>, K>
    where
        K: 'static,
    {
        staged.derive_term(cipher, outer)
    }

    fn derive_output_term<'a, NULLNESS, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, NULLNESS::Item<MatchTerms<C>>, K>
    where
        NULLNESS: Nullness,
        K: 'static,
    {
        staged.derive_output_term::<NULLNESS, _, _>(cipher, outer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::matching::{
        matching, DefaultTokenizer, NoFilter, WithBloomFilter, WithTokenizer,
    };
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::Error;
    use crate::{EmptyError, StackCipher};
    use recipher_aead::plaintext::AsValueKind;
    use recipher_aead::{EncryptError, Unencryptable};

    // A declaration that can run has a component in its context, so no
    // public call reaches a context with none. The tests call the step
    // itself.

    /// The match terms of `value` through `index`, derived under `outer`.
    async fn derive<TOKENIZER, FILTER, BLOOM, EXPECTED>(
        cipher: &StackCipher<FakeDataKeySource>,
        index: MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<MatchTerms<MatchIndex>, Error> {
        let staged = walk(&index, value)?;
        index
            .derive_term(staged, &cipher.default_keyset(), &outer)
            .await
    }

    /// The item of `value` in the terms of a typed output, through `index`,
    /// in a declaration whose plaintext is `P`, derived under `outer`.
    async fn derive_output<P>(
        cipher: &StackCipher<FakeDataKeySource>,
        index: MatchIndex,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<<MatchIndex as IndexDeclaration>::OutputTerm<P::Null>, Error>
    where
        P: AsValueKind<Null: Nullness>,
    {
        let staged = value
            .visit(index.sink_for::<P>().checked())
            .map_err(|refused| Error::from(StageError::of(refused)))?;
        index
            .derive_output_term::<P::Null, _>(staged, &cipher.default_keyset(), &outer)
            .await
    }

    /// What the walk of `value` into the sink of `index` stages, or the
    /// crate's error for its refusal.
    fn walk<TOKENIZER, FILTER, BLOOM, EXPECTED>(
        index: &MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>,
        value: impl Encrypt,
    ) -> Result<MatchStaged, Error> {
        value
            .visit(index.sink().checked())
            .map_err(|refused| StageError::of(refused).into())
    }

    /// The cause of `result`, when an index refused the value at the root.
    fn refused_at_the_root<T>(result: &Result<T, Error>) -> Option<&TermError> {
        match result {
            Err(Error::Input(refusal)) => match &**refusal {
                refusal::Error::IndexRefused {
                    location,
                    row: None,
                    cause,
                } if location.steps().is_empty() => Some(cause),
                _ => None,
            },
            _ => None,
        }
    }

    /// What `index` writes for `value`, under `outer`.
    async fn fold<TOKENIZER, FILTER, BLOOM, EXPECTED>(
        cipher: &StackCipher<FakeDataKeySource>,
        index: MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<StackCipherText, Error> {
        let staged = walk(&index, value)?;
        index
            .fold_encrypt(staged, &cipher.default_keyset(), outer)
            .await
    }

    /// Whether `result` is the refusal of a context with no component.
    fn has_no_component<T>(result: &Result<T, Error>) -> bool {
        matches!(result, Err(Error::Other(error)) if error.is::<EmptyError>())
    }

    /// The match index under options that it cannot use: a filter of 100
    /// positions.
    fn bad_size() -> MatchIndex<DefaultTokenizer, NoFilter, WithBloomFilter> {
        matching().with_bloom_filter(3, 100)
    }

    mod given_a_context_with_no_component {
        use super::*;

        #[tokio::test]
        async fn refuses_text() {
            let cipher = cipher().await;

            let refused = derive(&cipher, matching(), "Ada", OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a term with no context should be refused, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_null_for_its_context_first() {
            let cipher = cipher().await;

            let refused = fold(&cipher, matching(), None::<String>, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_bad_options_before_its_context() {
            let cipher = cipher().await;

            let refused = derive(&cipher, bad_size(), "Ada", OuterContext::empty()).await;

            assert!(
                matches!(
                    refused_at_the_root(&refused),
                    Some(TermError::InvalidOptions(_))
                ),
                "the walk should refuse the options before the context is checked, got: {refused:?}"
            );
        }
    }

    mod given_options_that_the_index_cannot_use {
        use super::*;

        #[tokio::test]
        async fn refuses_text() {
            let cipher = cipher().await;

            let refused = derive(&cipher, bad_size(), "Ada", with_paths(["users"])).await;

            assert!(
                matches!(
                    refused_at_the_root(&refused),
                    Some(TermError::InvalidOptions(_))
                ),
                "options that the index cannot use should be refused, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_null() {
            let cipher = cipher().await;

            let refused = fold(&cipher, bad_size(), None::<String>, with_paths(["users"])).await;

            assert!(
                matches!(
                    refused_at_the_root(&refused),
                    Some(TermError::InvalidOptions(_))
                ),
                "options that the index cannot use should be refused whatever the value, got: {refused:?}"
            );
        }

        /// A term alone refuses the options before the walk, as a refusal
        /// of the declaration.
        #[test]
        fn refuses_them_before_the_walk_of_a_term_alone() {
            let refused: Result<MatchStaged, Error> = bad_size().stage("Ada").map_err(Error::from);

            assert!(
                matches!(
                    refused_at_the_root(&refused),
                    Some(TermError::InvalidOptions(_))
                ),
                "the stage should refuse the options, got: {:?}",
                refused.err()
            );
        }

        #[tokio::test]
        async fn refuses_them_before_text_that_it_cannot_normalize() {
            let cipher = cipher().await;

            // Unicode 16 assigns no character to U+0378.
            let refused = derive(&cipher, bad_size(), "\u{0378}", with_paths(["users"])).await;

            assert!(
                matches!(
                    refused_at_the_root(&refused),
                    Some(TermError::InvalidOptions(_))
                ),
                "the options should be checked before the text, got: {refused:?}"
            );
        }
    }

    mod given_an_ngram_length_above_the_limit {
        use super::*;
        use crate::encrypt::{ciphertext, EncryptionDeclaration as _};
        use crate::index::matching::tokenize::MAX_NGRAM_LENGTH;
        use crate::index::Tokenizer;
        use crate::{op, segment};

        fn too_long() -> MatchIndex<WithTokenizer> {
            matching().with_tokenizer(Tokenizer::Ngram {
                length: MAX_NGRAM_LENGTH + 1,
            })
        }

        /// A keyset that `cipher` has not loaded. A call through it loads the
        /// keyset with its first request.
        fn not_loaded(
            cipher: &StackCipher<FakeDataKeySource>,
        ) -> KeysetCipher<'_, FakeDataKeySource> {
            cipher.keyset(stack_kms::IdentifiedBy::Name("acme".to_string().into()))
        }

        /// Whether `message` names the limit.
        fn names_the_limit(message: &str) -> bool {
            message.ends_with(&format!("at most {MAX_NGRAM_LENGTH}"))
        }

        #[tokio::test]
        async fn refuses_a_value_before_any_key_is_requested() {
            let cipher = cipher().await;
            for keyset in [cipher.default_keyset(), not_loaded(&cipher)] {
                let call = ciphertext()
                    .index(too_long())
                    .path(segment!("users"))
                    .encrypt("Ada", &keyset)
                    .pending();

                let failed = call.context().has_failed();
                let refused = call.await;

                assert!(failed, "the call should fail before any key is requested");
                assert!(
                    matches!(
                        refused_at_the_root(&refused),
                        Some(TermError::InvalidOptions(message)) if names_the_limit(message)
                    ),
                    "the refusal should name the limit, got: {refused:?}"
                );
            }
        }

        #[tokio::test]
        async fn refuses_a_query_before_any_key_is_requested() {
            let cipher = cipher().await;
            for keyset in [cipher.default_keyset(), not_loaded(&cipher)] {
                let call = ciphertext()
                    .index(too_long())
                    .path(segment!("users"))
                    .query::<op::Matches>()
                    .encrypt("Ada", &keyset)
                    .pending();

                let failed = call.context().has_failed();
                let refused = call.await.err();

                assert!(failed, "the query should fail before any key is requested");
                assert!(
                    matches!(
                        refused,
                        Some(Error::Term(TermError::InvalidOptions(message)))
                            if names_the_limit(message)
                    ),
                    "the refusal should name the limit, got: {refused:?}"
                );
            }
        }
    }

    mod given_a_null {
        use super::*;

        #[tokio::test]
        async fn writes_no_output() {
            let cipher = cipher().await;

            let outputs = fold(&cipher, matching(), None::<String>, with_paths(["users"])).await;

            assert!(
                matches!(&outputs, Ok(crate::CipherText::Map(nodes)) if nodes.is_empty()),
                "a null should have no match terms, got: {outputs:?}"
            );
        }

        /// Under a plaintext that can be null, a typed output has `None`
        /// for a null, as the tree of the null has no match terms.
        #[tokio::test]
        async fn derives_no_output_terms_under_a_plaintext_that_can_be_null() {
            let cipher = cipher().await;

            let terms = derive_output::<Option<String>>(
                &cipher,
                matching(),
                None::<String>,
                with_paths(["users"]),
            )
            .await;

            assert!(
                matches!(terms, Ok(None)),
                "a null should have no match terms, got: {terms:?}"
            );
        }

        /// A host walks its null as the scalar `(None, Physical::Null)`.
        /// Under a plaintext that can be null, the sink stages it as a
        /// null, with no text. Under a plaintext that is never null, the
        /// sink refuses it.
        #[test]
        fn treats_a_null_that_a_host_walks_as_a_null() {
            let taken = matching()
                .sink_for::<Option<String>>()
                .scalar(None, Physical::Null);
            let refused = matching().sink_for::<String>().scalar(None, Physical::Null);

            assert!(
                matches!(taken, Ok(MatchStaged { text: None, .. })),
                "a null that a host walks should be staged as a null"
            );
            assert!(
                refused.is_err(),
                "a plaintext that is never null should take no null that a host walks"
            );
        }

        /// Under a plaintext that is never null, the sink refuses a null
        /// before any key request.
        #[test]
        fn refuses_a_null_under_a_plaintext_that_is_never_null() {
            let refused = None::<String>
                .visit(matching().sink_for::<String>().checked())
                .err();

            let reason = match refused {
                Some(EncryptError::Shape(refusal)) => Some(refusal.reason()),
                _ => None,
            };
            assert_eq!(
                reason,
                Some(Unencryptable::WrongType),
                "a plaintext that is never null should take no null"
            );
        }

        #[tokio::test]
        async fn derives_no_terms_for_a_query() {
            let cipher = cipher().await;

            let refused = derive(&cipher, matching(), None::<String>, with_paths(["users"])).await;

            assert!(
                matches!(
                    &refused,
                    Err(Error::Other(error))
                        if matches!(error.downcast_ref(), Some(refusal::Error::Internal))
                ),
                "a query never stages a null, so a null here is a bug, got: {refused:?}"
            );
        }
    }

    mod given_text {
        use super::*;

        /// The item of text in a typed output is the terms that a query of
        /// the same text derives.
        #[tokio::test]
        async fn derives_the_output_terms_of_a_query() {
            let cipher = cipher().await;
            let users = || with_paths(["users"]);

            let terms = derive_output::<String>(&cipher, matching(), "ada lovelace", users())
                .await
                .expect("the typed output should derive the terms");
            let optional =
                derive_output::<Option<String>>(&cipher, matching(), "ada lovelace", users())
                    .await
                    .expect("the typed output should derive the terms");
            let query = derive(&cipher, matching(), "ada lovelace", users())
                .await
                .expect("a query should derive the terms");

            assert_eq!(
                terms.to_bytes(),
                query.to_bytes(),
                "under a plaintext that is never null, the item should be the terms of a query"
            );
            assert_eq!(
                optional.map(|terms| terms.to_bytes()),
                Some(query.to_bytes()),
                "under a plaintext that can be null, the item should be `Some` of the terms of a query"
            );
        }
    }

    mod given_a_scalar_that_is_not_text {
        use super::*;

        #[test]
        fn refuses_each_kind_in_the_walk() {
            let refusals = [
                true.visit(matching().sink().checked()).err(),
                7u32.visit(matching().sink().checked()).err(),
                1.5f64.visit(matching().sink().checked()).err(),
                vec![1u8, 2].visit(matching().sink().checked()).err(),
            ];

            for refused in refusals {
                let reason = match refused {
                    Some(EncryptError::Shape(refusal)) => Some(refusal.reason()),
                    _ => None,
                };
                assert_eq!(
                    reason,
                    Some(Unencryptable::WrongType),
                    "the walk should refuse a value that is not text"
                );
            }
        }
    }

    mod given_text_that_it_cannot_normalize {
        use super::*;

        #[tokio::test]
        async fn refuses_it() {
            let cipher = cipher().await;

            let refused = derive(&cipher, matching(), "\u{0378}", with_paths(["users"])).await;

            assert!(
                matches!(refused_at_the_root(&refused), Some(TermError::Normalize(_))),
                "text with no normal form should be refused, got: {refused:?}"
            );
        }
    }

    mod given_text_with_no_token {
        use super::*;

        #[tokio::test]
        async fn stores_the_empty_filter() {
            let cipher = cipher().await;

            let terms = derive(&cipher, matching(), "", with_paths(["users"])).await;

            assert!(
                matches!(&terms, Ok(terms) if terms.positions().is_empty()),
                "text with no token should be the empty filter, got: {terms:?}"
            );
        }
    }
}
