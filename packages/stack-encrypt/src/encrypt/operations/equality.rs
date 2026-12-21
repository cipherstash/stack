//! The [`equality()`] operation: the equality index, as a declaration.

use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull, TakesScalar,
};
use recipher_aead::ScalarOrNull;
use recipher_normalize::{Normalized, Terms};

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::operations::not_a_scalar;
use crate::encrypt::operations::query::{QueryOf, TakesQuery};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, WalkError,
};
use crate::field_reference::QueryInput;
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
/// [`ciphertext()`](crate::encrypt::ciphertext) takes. Every null is
/// sealed, so a null of any type is given a term: the term of a null. A
/// value with no equality term, such as a boolean, is refused with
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
///
/// Only the sink of an equality term makes one.
pub struct EqualityStaged(TermStaged);

/// What the walk gave an equality term.
enum TermStaged {
    /// The normalized scalar of each term that the walk gave. One, for a
    /// value that has an equality term. The bytes of each are wiped when
    /// they are dropped.
    Terms(Vec<recipher_normalize::Term>),
    /// Why the index refused the value: text that it cannot normalize.
    Refused(TermError),
}

impl EqualityStaged {
    /// What the sink of `recipher-normalize` writes, when `walk` gives it
    /// one scalar or one null.
    ///
    /// The index's own refusal does not stop the walk. It is kept, and
    /// the fold refuses the value with it. Any other error stops the walk.
    fn from_walk(
        walk: impl FnOnce(Terms<'_, WalkError>) -> Result<(), WalkError>,
    ) -> Result<Self, WalkError> {
        let mut terms = Vec::new();
        match walk(Terms::new(&mut terms)) {
            Ok(()) => Ok(Self(TermStaged::Terms(terms))),
            Err(error) => TermError::of_normalize(&error)
                .map(|refused| Self(TermStaged::Refused(refused)))
                .ok_or(error),
        }
    }
}

/// The sink of an equality term: one scalar, or a null. It returns the
/// normalized scalar.
///
/// A value that the index cannot normalize does not stop the walk. The
/// sink returns the reason, and the fold refuses the value with it before
/// any key is requested. So the other sink of the walk, such as the sink
/// of a ciphertext, still gets the value.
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
        EqualityStaged::from_walk(|terms| terms.scalar(ty, value))
    }
}

impl TakesNull for EqualitySink {
    fn null(self) -> Result<EqualityStaged, WalkError> {
        EqualityStaged::from_walk(|terms| terms.null())
    }

    fn typed_null(self, ty: FixedType) -> Result<EqualityStaged, WalkError> {
        EqualityStaged::from_walk(|terms| terms.typed_null(ty))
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

/// A query of the equality index takes what a field reference's query
/// takes ([`QueryInput`]). The query stores the value owned. The index
/// answers the query itself.
impl<V> TakesQuery<V> for Equality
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
    ) -> Pending<'a, EqualityTerm, K>
    where
        K: 'static,
    {
        // The context is checked once, before the term of the value. So a
        // declaration is refused for its context whatever its value.
        outer
            .check()
            // The paths and the partitions. A bind is never in it.
            .and_then(|()| {
                outer
                    .term()
                    .ok_or_else(|| Error::Other(Box::new(EmptyError)))
            })
            .and_then(|context| {
                let terms = match staged.0 {
                    TermStaged::Terms(terms) => terms,
                    TermStaged::Refused(refused) => return Err(refused.into()),
                };
                one_term(terms).map(|normalized| (normalized, context))
            })
            .map(|(normalized, context)| {
                // The view of the call shows the term's context beside the
                // context of the ciphertext that it is stored with.
                let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                cipher
                    .equality_term_under(normalized, context.clone())
                    .under_context(context, stored)
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// The normalized scalar of the one term of a value: a term at the root.
/// A value with an equality domain is one scalar, and gives one term. A
/// null gives the term of a null. A boolean gives no term. The rule is the one that every other equality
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
    ) -> Result<EqualityTerm, Error> {
        let staged = value
            .visit(equality().sink().checked())
            .expect("the walk should take the value");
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
        async fn refuses_a_bool_for_its_context_first() {
            let cipher = cipher().await;

            let refused = derive(&cipher, true, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "the context should be checked before the term of the value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_text_that_it_cannot_normalize_for_its_context_first() {
            let cipher = cipher().await;

            // Unicode 16 assigns no character to U+0378.
            let refused = derive(&cipher, "\u{0378}", OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "the context should be checked before the text is normalized, got: {refused:?}"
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
