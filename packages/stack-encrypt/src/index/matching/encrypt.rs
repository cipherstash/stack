//! The impls of the traits of [`encrypt`](crate::encrypt) for
//! [`MatchIndex`]: its sink, what it stages, and its fold.

use recipher_aead::plaintext::__private::discard_one;
use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Path as PlacePath, Physical, ScalarOrNullOnly, Sink, TakesNull,
    TakesScalar,
};
use vitaminc_prf::IntoPrfContext as _;

use super::{MatchIndex, MatchOptions, MatchTerms, MatchVerifier, TokenizedText};
use crate::__private::PrivateTrait;
use crate::context::{AtMostFour, IntoPath, OuterContext};
use crate::encrypt::adapters::{Found, IndexDeclaration, TakesIndex, TwoIndexes};
use crate::encrypt::operations::{not_a_scalar, wrong_type};
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    outputs, Declaration, ElementDeclaration, EncryptFold, Encrypts, PartitionDeclaration, Path,
    PathDeclaration, PathLabelling, WalkError,
};
use crate::error::refusal;
use crate::index::TermError;
use crate::op::{Between, Eq, Gt, Gte, Lt, Lte, Matches, No, OperatorAnswer, Yes};
use crate::target::IndexSpec;
use crate::{Encrypt, KeysetCipher, Pending, StackCipherText};

impl PrivateTrait for MatchIndex {}

/// An index has no context of its own, and takes no value from the
/// caller.
impl Declaration for MatchIndex {
    type GivenPartitions = ();
    type GivenBinds = ();
    type GivenPaths = ();
}

/// A term alone takes a path, as a ciphertext does.
impl PathDeclaration for MatchIndex {}

/// The first segment of a path can be a label, or not.
impl<Segment> PathLabelling<Segment> for MatchIndex {}

/// A term alone takes a partition after its path. A term alone takes no
/// bind: a term is never derived under a bind.
impl<P> PartitionDeclaration for Path<MatchIndex, P>
where
    P: IntoPath,
    P::Given<()>: AtMostFour,
{
}

/// The match index answers `op::Matches`, and no other operator.
impl OperatorAnswer<Matches> for MatchIndex {
    type Answer = Yes;
}

/// The match index answers no operator but `op::Matches`.
macro_rules! answers_no {
    ($($op:ident),+) => {$(
        impl OperatorAnswer<$op> for MatchIndex {
            type Answer = No;
        }
    )+};
}
answers_no!(Eq, Lt, Lte, Gt, Gte, Between);

/// Two match indexes, whatever their options.
impl<Op> TakesIndex<Op, MatchIndex> for Found<MatchIndex> where
    MatchIndex: TwoIndexes<Op, MatchIndex>
{
}

/// Each element of a sequence can have the match index.
impl ElementDeclaration for MatchIndex {}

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
    fn derive_terms<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<MatchTerms<MatchIndex>>, K>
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
}

/// The sink of the match index, with the options of the index: one
/// scalar, or a null. The sink returns the tokenized text.
///
/// Every value that the index refuses stops the walk, before any key is
/// requested. On its way out, each field and each element puts its step
/// in front of the place. So the error names where the value is.
pub struct MatchSink(MatchOptions);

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
            (None, Physical::Text(text)) => TokenizedText::for_storage(text, &self.0)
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
/// refused for a null too.
impl TakesNull for MatchSink {
    fn null(self) -> Result<MatchStaged, WalkError> {
        self.0
            .validate()
            .map(|_| MatchStaged {
                text: None,
                expected_tokens: None,
            })
            .map_err(TermError::into_walk_error)
    }

    fn typed_null(self, _: FixedType) -> Result<MatchStaged, WalkError> {
        self.null()
    }
}

/// The terms under the key `match`. A null has no match terms, so the
/// index writes no output for it.
impl EncryptFold for MatchIndex {
    type StagedPlaintext = MatchStaged;
    type Sink<'s> = MatchSink;

    fn sink(&self) -> MatchSink {
        MatchSink(self.options())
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
        staged.derive_terms(cipher, &outer).map(move |terms| {
            terms.map_or_else(outputs::nothing, |terms| {
                outputs::term(output_key, terms.into())
            })
        })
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
    note = "a null has no match terms: a field of a record takes a null, and the index writes no terms for it"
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
impl<V: MatchText> Encrypts<V> for MatchIndex {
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
                    place: PlacePath::default(),
                    row: None,
                    cause: refused,
                }))
            }
            Ok(_) => stage_any_shape(self, value),
        }
    }
}

/// The terms are the frozen encoding of [`MatchTerms`]: each position as a
/// little-endian `u16`, sorted. Their options are the options of the
/// index, a value, so the type of the terms names the index and not a
/// [`MatchConfig`](crate::index::MatchConfig).
impl IndexDeclaration for MatchIndex {
    type Term = MatchTerms<MatchIndex>;

    fn spec(&self) -> IndexSpec {
        IndexSpec::Match(self.options())
    }

    /// The terms of a query, or of a term alone. A query takes text only,
    /// so it never stages a null. A null here is refused with an internal
    /// error.
    fn derive_term<'a, K>(
        self,
        staged: MatchStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, MatchTerms<MatchIndex>, K>
    where
        K: 'static,
    {
        staged
            .derive_terms(cipher, outer)
            .try_map(|terms| terms.ok_or_else(|| refusal::Error::Internal.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::matching::matching;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::Error;
    use crate::{EmptyError, StackCipher};
    use recipher_aead::{EncryptError, Unencryptable};

    // A declaration that can run has a component in its context, so no
    // public call reaches a context with none. The tests call the step
    // itself.

    /// The match terms of `value` through `index`, derived under `outer`.
    async fn derive(
        cipher: &StackCipher<FakeDataKeySource>,
        index: MatchIndex,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<MatchTerms<MatchIndex>, Error> {
        let staged = walk(&index, value)?;
        index
            .derive_term(staged, &cipher.default_keyset(), &outer)
            .await
    }

    /// What the walk of `value` into the sink of `index` stages, or the
    /// crate's error for its refusal.
    fn walk(index: &MatchIndex, value: impl Encrypt) -> Result<MatchStaged, Error> {
        value
            .visit(index.sink().checked())
            .map_err(|refused| StageError::of(refused).into())
    }

    /// The cause of `result`, when an index refused the value at the root.
    fn refused_at_the_root<T>(result: &Result<T, Error>) -> Option<&TermError> {
        match result {
            Err(Error::Input(refusal)) => match &**refusal {
                refusal::Error::IndexRefused {
                    place,
                    row: None,
                    cause,
                } if place.steps().is_empty() => Some(cause),
                _ => None,
            },
            _ => None,
        }
    }

    /// What `index` writes for `value`, under `outer`.
    async fn fold(
        cipher: &StackCipher<FakeDataKeySource>,
        index: MatchIndex,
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
    fn bad_size() -> MatchIndex {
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
