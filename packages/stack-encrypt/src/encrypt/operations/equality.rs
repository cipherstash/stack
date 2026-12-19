//! The [`equality()`] operation: the equality index, as a declaration.

use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull, TakesScalar,
};
use recipher_aead::{EncryptError, ScalarOrNull};
use recipher_normalize::{Normalized, Terms};

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::operations::not_a_scalar;
use crate::encrypt::{
    outputs, Declaration, EncryptFold, EncryptOutput, Encrypts, PartitionDeclaration, Path,
    PathDeclaration, PathLabelling, WalkError,
};
use crate::index::{EqualityTerm, TermError};
use crate::target::{Equality, IndexSpec};
use crate::{EmptyError, Error, KeysetCipher, Pending, StackCipherText};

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
/// [`ciphertext()`](crate::encrypt::ciphertext) takes. A null is given a
/// term when a ciphertext seals it: a typed null, and the null of a bool.
/// A null of text, of bytes, or of a JSON document is not stored, so no
/// term is written for it. See [`ciphertext()`](crate::encrypt::ciphertext)
/// for the rule. A value with no
/// equality term, such as a boolean, is refused with
/// [`TermError::NoEqualityTerm`]. Text with a code point that Unicode 16
/// does not assign is refused with [`TermError::Normalize`]. No key is
/// requested for a refused value.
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

/// What the walk stages for an equality term.
#[derive(Default)]
pub struct EqualityStaged {
    /// The normalized scalar of each term that the walk gave. One, for a
    /// value that has an equality term. The bytes of each are wiped when
    /// they are dropped.
    terms: Vec<recipher_normalize::Term>,
    /// Why the index refused the value: text that it cannot normalize.
    refused: Option<TermError>,
    /// Whether the walk gave a null that is not stored. No term is
    /// written for it.
    omitted: bool,
}

/// The sink of an equality term: one scalar, or a null.
///
/// The sink keeps the normalized scalar. A value that the index cannot
/// normalize does not stop the walk. The sink keeps the reason, and the
/// fold refuses the value with it before any key is requested. So the
/// other sink of the walk, such as the sink of a ciphertext, still gets
/// the value.
pub struct EqualitySink<'s> {
    terms: Terms<'s, WalkError>,
    refused: &'s mut Option<TermError>,
    omitted: &'s mut bool,
}

/// Keep in `refused` why the index refused a scalar, when `result` is the
/// index's own refusal, and go on with the walk. Any other error stops
/// the walk.
fn keep(refused: &mut Option<TermError>, result: Result<(), WalkError>) -> Result<(), WalkError> {
    let normalize = match &result {
        Err(EncryptError::Source(source)) => source
            .inner()
            .downcast_ref::<recipher_normalize::TermError>()
            .map(|term| TermError::Normalize(term.error())),
        _ => None,
    };
    match normalize {
        Some(normalize) => {
            *refused = Some(normalize);
            Ok(())
        }
        None => result,
    }
}

/// An equality term takes a scalar or a null. `checked()` returns a sink
/// that refuses every other shape when the code runs, as the sink of a
/// ciphertext does.
impl Sink for EqualitySink<'_> {
    type Ok = ();
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

impl TakesScalar for EqualitySink<'_> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<(), WalkError> {
        keep(self.refused, self.terms.scalar(ty, value))
    }
}

impl TakesNull for EqualitySink<'_> {
    fn null(self) -> Result<(), WalkError> {
        keep(self.refused, self.terms.null())
    }

    /// No term is written for a null that is not stored. The ciphertext
    /// beside the index stores nothing for it either.
    fn omitted_null(self) -> Result<(), WalkError> {
        *self.omitted = true;
        Ok(())
    }

    fn typed_null(self, ty: FixedType) -> Result<(), WalkError> {
        keep(self.refused, self.terms.typed_null(ty))
    }
}

impl EncryptFold for Equality {
    type StagedPlaintext = EqualityStaged;
    type Sink<'s> = EqualitySink<'s>;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        EqualitySink {
            terms: Terms::new(&mut staged.terms),
            refused: &mut staged.refused,
            omitted: &mut staged.omitted,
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
        let output_key = self.spec().key();
        self.derive_term(staged, cipher, &outer)
            .map(move |term| match term {
                Some(term) => outputs::term(output_key, term.into()),
                None => outputs::nothing(),
            })
    }

    fn is_omitted(staged: &Self::StagedPlaintext) -> bool {
        staged.omitted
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
    V::Nullable<StackCipherText>: EncryptOutput,
{
    /// As for a ciphertext: an `Option` of the outputs for an `Option`.
    type Encrypted = V::Nullable<StackCipherText>;

    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit_scalar_or_null(self.sink(staged)).map(drop)
    }
}

impl IndexDeclaration for Equality {
    type Term = EqualityTerm;

    fn spec(&self) -> IndexSpec {
        IndexSpec::Equality
    }

    fn derive_term<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<EqualityTerm>, K>
    where
        K: 'static,
    {
        let EqualityStaged {
            terms,
            refused,
            omitted,
        } = staged;
        // A null that is not stored has no term to derive.
        let terms = (!omitted).then_some(terms);
        // The context is checked once, for a value and for a null that is
        // not stored. So a declaration is refused for the same reasons,
        // whatever its value.
        refused
            .map_or(Ok(()), |refused| Err(refused.into()))
            .and_then(|()| outer.check())
            // The paths and the partitions. A bind is never in it.
            .and_then(|()| {
                outer
                    .term()
                    .ok_or_else(|| Error::Other(Box::new(EmptyError)))
            })
            .and_then(|context| {
                terms
                    .map(one_term)
                    .transpose()
                    .map(|normalized| (normalized, context))
            })
            .map(|(normalized, context)| match normalized {
                // The view of the call shows the term's context beside the
                // context of the ciphertext that it is stored with.
                Some(normalized) => {
                    let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                    cipher
                        .equality_term_under(normalized, context.clone())
                        .under_context(context, stored)
                        .map(Some)
                }
                // No key is requested.
                None => Pending::ready(cipher, Ok(None)),
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// The normalized scalar of the one term of a value: a term at the root.
/// A value with an equality domain is one scalar, and gives one term. A
/// boolean gives no term. The rule is the one that every other equality
/// term follows (`index::normalized`).
fn one_term(mut terms: Vec<recipher_normalize::Term>) -> Result<Normalized, Error> {
    match (terms.pop(), terms.is_empty()) {
        (Some(term), true) if term.path.steps().is_empty() => Ok(term.normalized),
        _ => Err(TermError::NoEqualityTerm.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{Encrypt, StackCipher};

    // A declaration that can run has a component in its context, so no public
    // call reaches a context with none. The tests call the step itself.

    /// The term of `value`, derived under `outer`.
    async fn derive(
        cipher: &StackCipher<FakeDataKeySource>,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<Option<EqualityTerm>, Error> {
        let mut staged = EqualityStaged::default();
        let walked = value.visit(equality().sink(&mut staged).checked()).is_ok();
        assert!(walked, "the walk should take the value");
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
        async fn refuses_a_null_that_is_not_stored() {
            let cipher = cipher().await;

            let refused = derive(&cipher, None::<String>, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }
    }

    mod given_a_null_that_is_not_stored {
        use super::*;

        #[tokio::test]
        async fn derives_no_term() {
            let cipher = cipher().await;

            let derived = derive(&cipher, None::<String>, with_paths(["users"])).await;

            assert!(
                matches!(derived, Ok(None)),
                "a null that is not stored should have no term, got: {derived:?}"
            );
        }
    }
}
