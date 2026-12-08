//! Encryption: a value walked into an [`EncryptSink`], then sealed.
//!
//! [`plan`] walks a value into a staged tree of plaintext leaves.
//! [`encrypt`] then seals that tree with a cipher. [`shape`] has the rules
//! a value must keep to be encrypted. Both functions are re-exported from the crate root.

pub mod shape;
mod sink;

use crate::plaintext::{Encrypt, Error, SourceError};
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

impl<E> Error for EncryptError<E> {
    fn source(error: SourceError) -> Self {
        Self::Source(error)
    }
}

/// A frame writer that is teed with the encrypting sink reports its errors
/// as this type.
impl<E> From<crate::frame::FrameWriteError> for EncryptError<E> {
    fn from(error: crate::frame::FrameWriteError) -> Self {
        Self::Source(SourceError::new(error))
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
