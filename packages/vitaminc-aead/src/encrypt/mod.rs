//! Encryption: a value walked into an [`EncryptSink`], then sealed.
//!
//! [`plan`] walks a value into a tree of pending leaves. [`encrypt`] and
//! [`encrypt_async`] then seal that tree with a cipher. [`shape`] has the
//! rules a value must keep to be encrypted. The three functions are
//! re-exported from the crate root.

pub mod shape;
mod sink;

use core::future::Future;

use crate::plaintext::{Encrypt, Error, SourceError};
use crate::seal::{
    seal_all, seal_all_async, AsyncCipher, Cipher, LeafCount, Node, Pending, SealError,
};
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
/// Detected data-model and batch-count violations are errors, including
/// a value too long for the frame's `u32` length
/// prefixes ([`Unencryptable::Unwritable`],
/// [`Unencryptable::UnframablePassthrough`]) and a cipher that returns the
/// wrong number of leaves ([`EncryptError::Count`]). The value often comes
/// from a host (a JavaScript object, a Go frame) and the cipher may be a
/// remote key provider, so neither is under the caller's control. A panic
/// there would let hostile input or a bad response abort the process: in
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
    /// The cipher returned the wrong number of leaves: a cipher bug, not a
    /// problem with the value.
    #[error("cipher returned {0}")]
    Count(LeafCount),
}

impl<E> Error for EncryptError<E> {
    fn source(error: SourceError) -> Self {
        Self::Source(error)
    }
}

impl<E> From<Refusal> for EncryptError<E> {
    fn from(refusal: Refusal) -> Self {
        Self::Shape(refusal)
    }
}

impl<E> From<SealError<E>> for EncryptError<E> {
    fn from(error: SealError<E>) -> Self {
        match error {
            SealError::Cipher(e) => Self::Cipher(e),
            SealError::Count(count) => Self::Count(count),
        }
    }
}

/// Walk a source into a tree of pending leaves. No cipher is involved:
/// this is the whole of the data-model work, and it is synchronous.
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
/// use vitaminc_aead::{plan, CipherText};
/// let tree = plan::<_, std::convert::Infallible, _>(42u32, "account")?;
/// assert!(matches!(tree, CipherText::Single(_)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn plan<'a, P, E, A>(value: P, aad: A) -> Result<Node<Pending>, EncryptError<E>>
where
    P: Encrypt,
    A: IntoAad<'a>,
{
    value.visit(EncryptSink::root(aad))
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
    Ok(seal_all(cipher, plan(value, aad)?)?)
}

/// Encrypt any source through an async cipher. A cipher with a batch API
/// seals the document in one round trip.
///
/// The walk happens here, before this returns, and the future holds only
/// the planned leaves. So the future is `Send` even when the source is not
/// (a JavaScript object behind a host binding).
///
/// # Errors and cancellation
///
/// Planning failures are stored in the returned future and reported when it is
/// polled. Sealing errors and incorrect batch result counts return no tree.
/// Dropping the future drops its plan and protected buffers; any remote work
/// already submitted by the cipher may still finish. See [`AsyncCipher`].
pub fn encrypt_async<'a, 'c, P, C, A>(
    value: P,
    cipher: &'c C,
    aad: A,
) -> impl Future<Output = Result<Node<C::Leaf>, EncryptError<C::Error>>> + Send + 'c
where
    P: Encrypt,
    C: AsyncCipher,
    A: IntoAad<'a>,
{
    let planned = plan(value, aad);
    async move { Ok(seal_all_async(cipher, planned?).await?) }
}
