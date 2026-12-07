//! Statically typed decryption as sinks.
//!
//! A type that can be decrypted names the [`Sink`] that builds it
//! ([`Decrypt`]). A scalar target is one function from a scalar, logical
//! plus physical, to the type, or `None` to refuse it ([`FromScalar`]);
//! every such type gets its sink for free. Containers push each child into
//! the parent through the child's own sink.
//!
//! Integer targets read the value, not the width: a `u32` accepts an `i8`
//! leaf holding 34 and refuses one holding -1. The width is a host-fidelity
//! hint. `Option<T>` reads null and `undefined` as `None` and defers
//! anything else to `T`. A typed null (see [`Sink::typed_null`]) is `None`
//! for an `Option<T>` whose `T` reads values of its type
//! ([`Decrypt::reads_null`]); any other target refuses it as the wrong
//! kind, and never reads it as a zero. `HashMap<String, T>` and `BTreeMap<String, T>`
//! read a map, each value through `T`'s sink.
//!
//! [`ScalarTarget`] is implemented for each target that is built from one
//! scalar. Those are the scalar targets and
//! [`OwnedFrame`](crate::OwnedFrame). An `Option`, a `Protected`, and a
//! derived newtype of a scalar target are also built from one scalar.
//!
//! Code that decrypts exactly one leaf bounds its target on `ScalarTarget`.
//! A target that needs a container then does not compile. No one implements
//! `ScalarTarget` directly: a target has it when its sink implements
//! [`TakesScalar`].
//!
//! `Protected<T>` is a target for every `T` that implements
//! [`DecryptProtected`]: any scalar target that can be wiped, and a
//! `Vec<T>` or `Option<T>` of such targets, nested to any depth. A
//! protected target is built inside its wrapper from the start, so a walk
//! that fails part way wipes whatever it had already decoded.
//!
//! A struct's sink is what `#[derive(Decrypt)]` generates, out of the
//! pieces here: a map sink with one slot per field, whose `entry` hands
//! back [`Either`] of the fields' own sinks ([`Forward`] for a sealed
//! field, [`Clear`] for a passthrough one). A newtype's sink is its inner
//! type's, [`Wrapped`] so the result is rewrapped. A field decoded before
//! a later entry is refused is dropped as an ordinary value, so a secret
//! field should be a `Protected<T>`, which wipes itself, whatever the
//! struct around it does.
//!
//! Nothing here knows whether the cipher was sync or async: the opened tree
//! is walked after every await has completed.
//!
//! [`Decrypt`] is re-exported from the crate root.

mod sinks;
mod target;
pub(crate) mod walk;

use crate::plaintext::{Error, SourceError};
use crate::seal::{AsyncCipher, Cipher, Node};
use crate::IntoAad;
use walk::{decrypt_into, decrypt_into_async, DecryptError};

// Names that the docs in this file link to.
#[cfg(doc)]
use crate::plaintext::Sink;

pub use sinks::{
    Clear, Dict, DictEntries, Either, Forward, ForwardEnd, Insert, List, ListSeq, Never, Nothing,
    Optional, ProtectedList, ProtectedListSeq, ProtectedOptional, ProtectedPush, Push, Put, Rewrap,
    ScalarProtected, ScalarSink, Slot, SomeProtected, Some_, Wrap, WrapEnd, Wrapped, WrappedEnd,
};
pub use target::{Decrypt, DecryptProtected, FromScalar, ScalarTarget, TakesScalar};

/// Why a typed target refused what it was given.
///
/// Non-exhaustive, so a target can add refusals without a breaking change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The ciphertext holds something other than the named kind.
    #[error("expected {0}")]
    Expected(&'static str),
    /// A map holds a key the target has no field for.
    #[error("unknown key {0:?}")]
    UnknownKey(String),
    /// A map holds the same key twice.
    #[error("duplicate key {0:?}")]
    DuplicateKey(String),
    /// A map is missing the named field.
    #[error("missing field {0:?}")]
    MissingField(&'static str),
    /// The source stopped the walk (only reachable through a passthrough).
    #[error("source failed: {0}")]
    Source(#[source] SourceError),
}

impl DecodeError {
    /// A map holds `key`, which the target has no field for.
    pub fn unknown_key(key: &str) -> Self {
        Self::UnknownKey(key.to_owned())
    }

    /// A map holds `key` twice.
    pub fn duplicate_key(key: &str) -> Self {
        Self::DuplicateKey(key.to_owned())
    }
}

impl Error for DecodeError {
    fn source(error: SourceError) -> Self {
        Self::Source(error)
    }
}

/// Decrypt into `T`.
///
/// Opens all leaves, then builds an owned target through [`Decrypt::sink`].
/// Use `Protected<T>` for secret output whose partial values must be wiped.
///
/// # Errors
///
/// Returns authentication/backend failures, malformed-tree/leaf failures, or
/// [`DecodeError`] when `T` refuses the value. The ciphertext is consumed even
/// on failure. Partially decoded target values are dropped using their own
/// drop behavior; ordinary targets do not acquire zeroization automatically.
pub fn decrypt<'a, T, C, A>(
    cipher: &C,
    node: Node<C::Leaf>,
    aad: A,
) -> Result<T, DecryptError<DecodeError, C::Error>>
where
    T: Decrypt,
    C: Cipher,
    A: IntoAad<'a>,
{
    decrypt_into(cipher, node, aad, T::sink())
}

/// Decrypt into `T` through an async cipher. Gives the same result as
/// [`decrypt`] for the same ciphertext.
///
/// Reports the same categories of errors as [`decrypt`]. All opening awaits
/// finish before the target receives plaintext. Dropping the future drops its
/// owned state but does not guarantee cancellation of remote cipher work.
pub async fn decrypt_async<'a, T, C, A>(
    cipher: &C,
    node: Node<C::Leaf>,
    aad: A,
) -> Result<T, DecryptError<DecodeError, C::Error>>
where
    T: Decrypt,
    C: AsyncCipher,
    A: IntoAad<'a>,
{
    decrypt_into_async(cipher, node, aad, T::sink()).await
}

#[cfg(test)]
mod tests;
