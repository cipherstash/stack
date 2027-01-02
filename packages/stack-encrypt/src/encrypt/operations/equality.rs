//! The [`equality()`] operation: the equality index, as a declaration.

use recipher_aead::plaintext::{
    AsValueKind, Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull,
    TakesScalar,
};
use recipher_aead::ScalarOrNull;
use recipher_normalize::{NormalizeError, Normalized};
use vitaminc_prf::IntoPrfContext as _;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use crate::dynamic::DynamicIndex;
use crate::encrypt::adapters::{
    IndexDeclaration, IndexPlaintext, IndexPlaintextOf, Nullness, TakesValue, TakesValueOf,
};
use crate::encrypt::operations::not_a_scalar;
use crate::encrypt::operations::query::{QueryOf, TakesQuery};
use crate::encrypt::traits::StageError;
#[cfg(feature = "dynamic")]
use crate::encrypt::{adapters::IndexStatedPlaintext, StatedPlaintext};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, StatedKind, Unstated, ValueOf, WalkError,
};
use crate::field_reference::QueryInput;
use crate::index::{equality_of_normalized, EqualityTerm, TermError};
use crate::target::{Equality, IndexSpec};
use crate::{KeysetCipher, Pending, StackCipherText};

/// Derive the equality term of the value: the equality index, as a
/// declaration.
///
/// The term is the one that [`EqualityTerm`] describes: one block of a
/// keyed hash over the normalized value. Two equal values under one
/// context give one term. A query for a value sends the term of that
/// value, and the database finds the rows with the same term.
///
/// The term is written under the key `eq`, the key of
/// [`IndexSpec::Equality`]. The term is derived under the context of a
/// term: the paths and the partitions of the declaration. A bind is never
/// in it.
///
/// Give it to a ciphertext with
/// [`index`](crate::encrypt::Declaration::index), to store the term beside
/// the ciphertext:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().index(equality()).path(segment!("email"));
/// # let _ = email;
/// ```
///
/// Alone, with a path, it is a declaration that writes the term only. The
/// term equals the term that the same context stores beside a ciphertext.
///
/// The value is one scalar, or a null, as a
/// [`ciphertext()`](crate::encrypt::ciphertext) takes. Every null is
/// sealed, so a null of any type is given a term: the term of a null. A
/// value with no equality term, such as a boolean, is refused with
/// [`TermError::NoEqualityTerm`]. Text with a code point that Unicode 16
/// does not assign is refused with [`TermError::Normalize`]. No key is
/// requested for a refused value.
///
/// When a value is encrypted, the error is
/// [`Error::Input`](crate::Error::Input), with the `TermError` as the cause
/// of [`IndexRefused`](crate::error::refusal::Error::IndexRefused). A query
/// returns the `TermError` as [`Error::Term`](crate::Error::Term).
pub fn equality() -> Equality {
    Equality
}

impl PrivateTrait for Equality {}

/// An index has no context of its own, and takes no value from the
/// caller.
impl Declaration for Equality {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A term alone takes a path, as a ciphertext does.
impl PathDeclaration for Equality {}

/// The first segment of a path can be a label, or not.
impl<Segment> PathLabelling<Segment> for Equality {}

/// A term alone takes a partition after its path. A term alone takes no
/// bind: a term is never derived under a bind.
impl<P> PartitionDeclaration for Path<Equality, P> where P: IntoPath {}

/// What the walk stages for an equality term: the normalized scalar.
///
/// A null of any type has a normalized form: the null of
/// `recipher-normalize`. The bytes of a normalized scalar are wiped when
/// it is dropped.
///
/// Only the sink of an equality term makes one. The type is public
/// because it is an associated type of a public trait. Its field is
/// private.
pub struct EqualityStaged(Normalized);

impl EqualityStaged {
    /// The normalized form of one scalar, or of a null.
    ///
    /// # Errors
    ///
    /// The [`TermError`] of a value with no equality term, such as a
    /// boolean, or of text that has no normal form. The error stops the
    /// walk. On its way out, each field and each element puts its step in
    /// front of the place. So the error names where the value is.
    fn normalize(ty: Option<Logical>, value: Physical<'_>) -> Result<Self, WalkError> {
        match recipher_normalize::normalize(ty, value) {
            Ok(normalized) => Ok(Self(normalized)),
            // A kind with no equality domain, such as a boolean.
            Err(NormalizeError::NoDomain) if matches!(ty, None | Some(Logical::Undefined)) => {
                Err(TermError::NoEqualityTerm.into_walk_error())
            }
            Err(error) => Err(TermError::Normalize(error).into_walk_error()),
        }
    }
}

/// The sink of an equality term: one scalar, or a null. It returns the
/// normalized scalar.
///
/// A value that the index refuses stops the walk, before any key is
/// requested.
pub struct EqualitySink;

/// An equality term takes a scalar or a null. `checked()` returns a sink
/// that refuses every other shape when the code runs, as the sink of a
/// ciphertext does.
impl Sink for EqualitySink {
    type Ok = EqualityStaged;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

impl TakesScalar for EqualitySink {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<EqualityStaged, WalkError> {
        EqualityStaged::normalize(ty, value)
    }
}

/// Every null has one term. A typed null is a plain null: equality has no
/// width, so the type adds nothing.
impl TakesNull for EqualitySink {
    fn null(self) -> Result<EqualityStaged, WalkError> {
        EqualityStaged::normalize(None, Physical::Null)
    }

    fn typed_null(self, _: FixedType) -> Result<EqualityStaged, WalkError> {
        EqualityStaged::normalize(None, Physical::Null)
    }
}

impl EncryptFold for Equality {
    type StagedPlaintext = EqualityStaged;
    type Sink<'s> = EqualitySink;

    fn sink(&self) -> EqualitySink {
        EqualitySink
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
        self.derive_term(staged, cipher, &outer)
            .map(move |term| outputs::term(output_key, term.into()))
    }
}

/// An equality term takes one scalar, or an `Option` of one, as a
/// ciphertext does.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<V> Encrypts<V> for Equality
where
    V: ScalarOrNull,
{
    fn stage(&self, value: V) -> Result<EqualityStaged, StageError> {
        value
            .visit_scalar_or_null(self.sink())
            .map_err(StageError::of)
    }
}

impl<V> PrivateTrait<QueryOf<V>> for Equality where V: QueryInput {}

/// A query of the equality index on a ciphertext that states no
/// plaintext takes what a field reference's query takes ([`QueryInput`]).
/// The query stores the value owned. The index answers the query itself.
impl<V> TakesQuery<V, Unstated> for Equality
where
    V: QueryInput,
{
    type Value = V::Value;
    type Via = Equality;

    fn via(&self) -> &Equality {
        self
    }

    fn into_value(value: V) -> V::Value {
        value.into_value()
    }
}

/// A query of the equality index on a ciphertext that states `T` takes a
/// value of `T`, or a borrow of one ([`ValueOf`]). The value is one that a
/// field reference's query takes ([`QueryInput`]). So a query of a
/// `String` takes a `String` or a `&str`, and no number. A query of an
/// `Option<String>` takes an `Option` too.
///
/// The term of a value of another type would be a term that no row of
/// this ciphertext has.
// The compiler reports the bound of the trait, with its text, and does
// not go on to the bounds of this impl.
#[diagnostic::do_not_recommend]
impl<V, T> TakesQuery<V, T> for Equality
where
    T: AsValueKind,
    V: QueryInput + ValueOf<T>,
{
    type Value = V::Value;
    type Via = Equality;

    fn via(&self) -> &Equality {
        self
    }

    fn into_value(value: V) -> V::Value {
        value.into_value()
    }
}

/// The equality index takes a plaintext of any kind.
impl<PLAINTEXT: StatedKind> PrivateTrait<IndexPlaintextOf<PLAINTEXT>> for Equality {}

impl<PLAINTEXT: StatedKind> IndexPlaintext<PLAINTEXT> for Equality {
    type Plaintext = PLAINTEXT;
}

/// The one impl of [`IndexPlaintext`] takes every plaintext unchanged.
#[cfg(feature = "dynamic")]
impl IndexStatedPlaintext for Equality {
    fn plaintext_with(stated: StatedPlaintext) -> Option<StatedPlaintext> {
        Some(stated)
    }
}

/// The equality index takes one scalar, or an `Option` of one, under every
/// plaintext.
impl<VALUE: ScalarOrNull, PLAINTEXT> PrivateTrait<TakesValueOf<(VALUE, PLAINTEXT)>> for Equality {}

impl<VALUE: ScalarOrNull, PLAINTEXT> TakesValue<VALUE, PLAINTEXT> for Equality {}

impl IndexDeclaration for Equality {
    type Term = EqualityTerm;
    type OutputTerm<NULLNESS: Nullness> = EqualityTerm;

    fn spec(&self) -> IndexSpec {
        IndexSpec::Equality
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic_index(&self) -> Option<DynamicIndex> {
        Some(DynamicIndex::Equality)
    }

    /// The walk has refused every value that the index refuses. So the
    /// context is the one check left, and it comes before any key is
    /// requested.
    fn derive_term<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, EqualityTerm, K>
    where
        K: 'static,
    {
        match outer.checked_term() {
            Ok(context) => {
                // The view of the call shows the term's context beside the
                // context of the ciphertext that it is stored with.
                let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                let normalized = staged.0;
                let prf_context = context.clone().into_prf_context();
                cipher
                    .term(move |prf| equality_of_normalized(prf, normalized, prf_context))
                    .under_context(context, stored)
            }
            Err(error) => Pending::failed(cipher, error),
        }
    }

    /// A null has an equality term too, so the item is the term under
    /// every plaintext.
    fn derive_output_term<'a, NULLNESS, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, EqualityTerm, K>
    where
        NULLNESS: Nullness,
        K: 'static,
    {
        self.derive_term(staged, cipher, outer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::traits::StageError;
    use crate::error::refusal;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{EmptyError, Encrypt, Error, StackCipher};

    // A declaration that can run has a component in its context, so no public
    // call reaches a context with none. The tests call the step itself.

    /// The term of `value`, derived under `outer`.
    async fn derive(
        cipher: &StackCipher<FakeDataKeySource>,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<EqualityTerm, Error> {
        let staged = value
            .visit(equality().sink().checked())
            .map_err(|refused| Error::from(StageError::of(refused)))?;
        equality()
            .derive_term(staged, &cipher.default_keyset(), &outer)
            .await
    }

    /// Whether `result` is the refusal of a context with no component.
    fn has_no_component<T>(result: &Result<T, Error>) -> bool {
        matches!(result, Err(Error::Other(error)) if error.is::<EmptyError>())
    }

    mod given_a_context_with_no_component {
        use super::*;

        #[tokio::test]
        async fn refuses_a_value() {
            let cipher = cipher().await;

            let refused = derive(&cipher, "ada@example.com", OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a term with no context should be refused, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_null_of_text() {
            let cipher = cipher().await;

            let refused = derive(&cipher, None::<String>, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_bool_before_its_context() {
            let cipher = cipher().await;

            let refused = derive(&cipher, true, OuterContext::empty()).await;

            assert!(
                matches!(
                    refused,
                    Err(Error::Input(ref refusal)) if matches!(
                        **refusal,
                        refusal::Error::IndexRefused { cause: TermError::NoEqualityTerm, .. }
                    )
                ),
                "the walk should refuse the value before the context is checked, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_text_that_it_cannot_normalize_before_its_context() {
            let cipher = cipher().await;

            // Unicode 16 assigns no character to U+0378.
            let refused = derive(&cipher, "\u{0378}", OuterContext::empty()).await;

            assert!(
                matches!(
                    refused,
                    Err(Error::Input(ref refusal)) if matches!(
                        **refusal,
                        refusal::Error::IndexRefused { cause: TermError::Normalize(_), .. }
                    )
                ),
                "the walk should refuse the text before the context is checked, got: {refused:?}"
            );
        }
    }

    mod given_a_null_of_text {
        use super::*;

        #[tokio::test]
        async fn derives_the_term_of_a_null() {
            let cipher = cipher().await;

            let text = derive(&cipher, None::<String>, with_paths(["users"])).await;
            let number = derive(&cipher, None::<u32>, with_paths(["users"])).await;

            assert!(
                matches!((&text, &number), (Ok(text), Ok(number)) if text == number),
                "a null of text should have the term of every other null, got: {text:?} and {number:?}"
            );
        }
    }
}
