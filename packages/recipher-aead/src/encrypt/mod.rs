//! Encryption: a value walked into an [`EncryptSink`], then sealed.
//!
//! [`plan`] walks a value into a staged tree of plaintext leaves.
//! [`encrypt`] then seals that tree with a cipher. [`shape`] has the rules
//! a value must keep to be encrypted. Both functions are re-exported from the crate root.

pub mod shape;
mod sink;

use crate::frame::FrameWriteError;
use crate::plaintext::{Encrypt, Error, SourceError, Step};
use crate::seal::{Cipher, Node, Plaintext};
use crate::IntoAad;
use shape::Refusal;

// Names that the docs in this file link to.
#[cfg(doc)]
use shape::Unencryptable;

pub use sink::EncryptSink;

/// Why encryption failed.
///
/// A cipher's own error is printed in the message rather than chained as
/// the `source()`, so a cipher error type need not implement `Error`.
///
/// Detected data-model violations are errors, including a value too long
/// for the frame's `u32` length prefixes ([`Unencryptable::Unwritable`],
/// [`Unencryptable::UnframablePassthrough`]). The value often comes from a
/// host (a JavaScript object, a Go frame), so it is not under the caller's
/// control. A panic there would let hostile input abort the process: in
/// the Node binding, a panic aborts Node.
///
/// A type that derives `Encrypt` cannot hit most of these. The derive
/// refuses a duplicate key, a struct that seals nothing and a type too deep
/// for [`MAX_DEPTH`](crate::frame::MAX_DEPTH) at compile time. What
/// remains is a value deeper than `MAX_DEPTH` through a field whose type
/// does not fix its depth (a recursive type, a frame, a hand-written
/// source), a value too long for the frame, a source's own error (such as
/// a passthrough frame that does not parse), a
/// `Raw` leaf whose value does not fit its logical type, and the cipher's
/// own errors.
#[derive(Debug, thiserror::Error)]
pub enum EncryptError<E> {
    /// The cipher refused to seal a leaf.
    #[error("cipher failed: {0}")]
    Cipher(E),
    /// The source stopped the walk, or a sink teed beside this one did
    /// (an index sink refusing a value, say); the error inside says which.
    #[error("source failed: {0}")]
    Source(#[source] SourceError),
    /// The value cannot be encrypted as given: why, and where in the
    /// value. See [`Refusal`].
    #[error("cannot encrypt: {0}")]
    Shape(Refusal),
}

impl<E> EncryptError<E> {
    /// This error, from the child at `step` of a container.
    ///
    /// A [`Shape`](Self::Shape) refusal comes back with `step` in front of
    /// its location ([`Refusal::under`]). So does a [`Source`](Self::Source)
    /// error ([`SourceError::under`]). A [`Cipher`](Self::Cipher) error
    /// comes back as it is: it has no location.
    pub fn under(self, step: Step) -> Self {
        match self {
            Self::Shape(refusal) => Self::Shape(refusal.under(step)),
            Self::Source(error) => Self::Source(error.under(step)),
            Self::Cipher(error) => Self::Cipher(error),
        }
    }
}

impl<E> Error for EncryptError<E> {
    fn source(error: SourceError) -> Self {
        Self::Source(error)
    }
}

/// A frame writer that is teed with the encrypting sink reports its errors
/// as this type.
///
/// | The frame writer's error | This error |
/// |---|---|
/// | `Source` | [`Source`](Self::Source), with the same cause |
/// | `DuplicateKey` | [`Shape`](Self::Shape): [`Unencryptable::DuplicateKey`] |
/// | `TooDeep` | `Shape`: [`Unencryptable::TooDeep`] |
/// | `Invalid` | `Shape`: [`Unencryptable::InvalidValue`] |
/// | `Unwritten` | `Shape`: [`Unencryptable::DroppedChild`] |
/// | Any other | `Shape`: [`Unencryptable::UnframablePassthrough`] |
///
/// The encrypting sink gives the same reason for the same value. So a
/// value is refused for one reason, whichever sink refuses it first.
///
/// A frame writer does not know where in the value it is writing. So the
/// location of the [`Refusal`] is always the whole value, with no steps.
impl<E> From<FrameWriteError> for EncryptError<E> {
    fn from(error: FrameWriteError) -> Self {
        let reason = match error {
            FrameWriteError::Source(cause) => return Self::Source(cause),
            FrameWriteError::DuplicateKey => shape::Unencryptable::DuplicateKey,
            FrameWriteError::TooDeep => shape::Unencryptable::TooDeep,
            FrameWriteError::Invalid => shape::Unencryptable::InvalidValue,
            FrameWriteError::Unwritten => shape::Unencryptable::DroppedChild,
            FrameWriteError::TooLong
            | FrameWriteError::CountMismatch
            | FrameWriteError::Unfinished => shape::Unencryptable::UnframablePassthrough,
        };
        Self::Shape(shape::refuse(&shape::Root, reason))
    }
}

impl<E> From<Refusal> for EncryptError<E> {
    fn from(refusal: Refusal) -> Self {
        Self::Shape(refusal)
    }
}

/// Walk a source into a staged tree of plaintext leaves. This uses no
/// cipher and no context, and it is synchronous. [`Node::seal`] seals the
/// result under a context.
///
/// # Errors
///
/// Returns [`EncryptError::Source`] or [`EncryptError::Shape`] if the source
/// fails or violates the tree/leaf rules. No partial plan is returned. The
/// owned `value` is consumed even on failure; pass a borrow to retain it.
///
/// # Examples
///
/// ```
/// use recipher_aead::{plan, CipherText};
/// let tree = plan::<_, std::convert::Infallible>(42u32)?;
/// assert!(matches!(tree, CipherText::Single(_)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn plan<P, E>(value: P) -> Result<Node<Plaintext>, EncryptError<E>>
where
    P: Encrypt,
{
    value.visit(EncryptSink::new())
}

/// Encrypt any source.
///
/// Plans and validates the whole source before calling the cipher. Passthrough
/// data stays in the clear. The source is consumed even if planning or sealing
/// fails; no partial ciphertext tree is returned.
///
/// # Errors
///
/// Returns source/shape errors from [`plan`] or a cipher error from sealing.
pub fn encrypt<'a, P, C, A>(
    value: P,
    cipher: &C,
    aad: A,
) -> Result<Node<C::Leaf>, EncryptError<C::Error>>
where
    P: Encrypt,
    C: Cipher,
    A: IntoAad<'a>,
{
    plan(value)?
        .seal(&aad.into_aad(), |plaintext, aad| {
            cipher.seal(plaintext, aad)
        })
        .map_err(EncryptError::Cipher)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::shape::Unencryptable;
    use super::*;

    /// The error that a teed frame writer reports for `error`.
    fn reported(error: FrameWriteError) -> EncryptError<Infallible> {
        error.into()
    }

    /// The reason of the refusal in `error`, if it is a refusal.
    fn reason(error: &EncryptError<Infallible>) -> Option<Unencryptable> {
        match error {
            EncryptError::Shape(refusal) => Some(refusal.reason()),
            _ => None,
        }
    }

    mod given_the_source_error_of_a_frame_writer {
        use super::*;

        #[test]
        fn is_a_source_error_with_the_same_cause() {
            let cause = SourceError::msg("the source failed");

            let error = reported(FrameWriteError::Source(cause));

            let message = match &error {
                EncryptError::Source(cause) => Some(cause.to_string()),
                _ => None,
            };
            assert_eq!(
                message.as_deref(),
                Some("the source failed"),
                "the cause should not be wrapped, got: {error:?}"
            );
        }
    }

    mod given_a_rule_that_the_encrypting_sink_has_too {
        use super::*;

        #[test]
        fn gives_the_reason_of_the_encrypting_sink() {
            let reasons = [
                FrameWriteError::DuplicateKey,
                FrameWriteError::TooDeep,
                FrameWriteError::Invalid,
                FrameWriteError::Unwritten,
            ]
            .map(|error| reason(&reported(error)));

            assert_eq!(
                reasons,
                [
                    Some(Unencryptable::DuplicateKey),
                    Some(Unencryptable::TooDeep),
                    Some(Unencryptable::InvalidValue),
                    Some(Unencryptable::DroppedChild),
                ],
                "each error should be a refusal for the matching reason"
            );
        }

        #[test]
        fn is_refused_at_the_root() {
            let error = reported(FrameWriteError::DuplicateKey);

            let steps = match &error {
                EncryptError::Shape(refusal) => Some(refusal.location().steps().len()),
                _ => None,
            };
            assert_eq!(
                steps,
                Some(0),
                "a frame writer has no location, so the location should have no steps"
            );
        }
    }

    mod given_a_rule_of_the_frame_alone {
        use super::*;

        #[test]
        fn is_an_unframable_passthrough() {
            let reasons = [
                FrameWriteError::TooLong,
                FrameWriteError::CountMismatch,
                FrameWriteError::Unfinished,
            ]
            .map(|error| reason(&reported(error)));

            assert_eq!(
                reasons,
                [Some(Unencryptable::UnframablePassthrough); 3],
                "each error should be a refusal as an unframable passthrough"
            );
        }
    }

    mod given_an_error_from_the_child_of_a_container {
        use super::*;
        use crate::plaintext::Location;

        #[test]
        fn puts_the_step_in_front_of_the_place_of_a_refusal() {
            let refused: EncryptError<Infallible> = Refusal::new(
                Unencryptable::NotAScalar,
                Location::new(vec![Step::Index(0)]),
            )
            .into();

            let steps = match refused.under(Step::Key(String::from("tags"))) {
                EncryptError::Shape(refusal) => Some(refusal.location().steps().to_vec()),
                _ => None,
            };
            assert_eq!(
                steps,
                Some(vec![Step::Key(String::from("tags")), Step::Index(0)]),
                "the step of the container should come first"
            );
        }

        #[test]
        fn puts_the_step_in_front_of_the_place_of_a_source_error() {
            let failed: EncryptError<Infallible> = EncryptError::Source(
                SourceError::msg("the index refused the value").under(Step::Index(0)),
            );

            let placed = match failed.under(Step::Key(String::from("tags"))) {
                EncryptError::Source(cause) => {
                    Some((cause.to_string(), cause.location().steps().to_vec()))
                }
                _ => None,
            };
            assert_eq!(
                placed,
                Some((
                    String::from("the index refused the value"),
                    vec![Step::Key(String::from("tags")), Step::Index(0)]
                )),
                "the step of the container should come first, and the cause should not change"
            );
        }

        #[test]
        fn keeps_a_cipher_error_as_it_is() {
            let failed: EncryptError<&str> = EncryptError::Cipher("key provider unavailable");

            assert!(
                matches!(
                    failed.under(Step::Index(2)),
                    EncryptError::Cipher("key provider unavailable")
                ),
                "a cipher error has no location, so it should come back as it is"
            );
        }
    }
}
