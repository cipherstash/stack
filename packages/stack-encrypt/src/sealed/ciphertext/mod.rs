//! The bytes of one leaf sealed by [`cipher::aes`](crate::cipher::aes):
//! `version(1) ‖ nonce(12) ‖ ciphertext ‖ tag(16)`.
//!
//! [`CipherTextBuilder`] writes a leaf and [`CipherTextReader`] reads one.
//! Each is staged: a step returns the type that does the next step, so a
//! leaf is always written, and read, in the same order.

use crate::cipher::aes::Nonce;
use bytes::{Buf, Bytes, BytesMut};
use recipher_aead::Unspecified;
use serde::{Deserialize, Serialize};
use std::array;
use vitaminc_protected::{Controlled, OpaqueDebug, Protected};

/// The first byte of every [`CipherText`]: the version of its layout.
///
/// The version covers the layout of the leaf and the way its AAD is
/// derived. A leaf of any other version is refused.
///
/// The byte is authenticated, as well as read. Every leaf's AAD binds it
/// through [`Context::for_leaf`](recipher_aead::Context::for_leaf). So a
/// leaf whose version byte is changed fails authentication. It cannot
/// select other rules for reading it.
///
/// In version 2, the plaintext is a type tag followed by the scalar's
/// bytes. Version 1 leaves have the same layout, but two writers made them:
/// one sealed tagged scalars, the other raw, untagged bytes. Nothing in a
/// version 1 leaf says which, so only version 2 opens.
pub(crate) const WIRE_VERSION: u8 = 2;

/// A sealed leaf: `version(1) ‖ nonce ‖ ciphertext ‖ tag`.
#[derive(OpaqueDebug, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct CipherText(Bytes);

impl CipherText {
    /// Consume the leaf and begin reading it, version first.
    /// Authentication is the cipher's job.
    pub(crate) fn into_reader(self) -> CipherTextReader {
        CipherTextReader(self.0)
    }

    /// The version byte, read without the key. `None` means the buffer is
    /// empty. This byte is not authenticated: use it to tell an old format
    /// from the current one after a failed decrypt, never to decide how to
    /// read a leaf.
    #[cfg(test)]
    pub(crate) fn wire_version(&self) -> Option<u8> {
        self.0.first().copied()
    }
}

impl CipherText {
    /// The length of the leaf inside, before it was sealed. The length is
    /// read without the key: the bytes after the version and the nonce,
    /// less the tag. AES-256-GCM adds no padding, so the length is exact.
    ///
    /// Refuses a version other than [`WIRE_VERSION`], because the layout
    /// of the rest is unknown then. Refuses bytes shorter than a version,
    /// a nonce, a tag, and one byte of plaintext. Every plaintext
    /// leaf has a tag of its own, of one byte at least.
    pub(crate) fn unsealed_len(&self) -> Result<usize, crate::SealedValueError> {
        use crate::cipher::aes::{NONCE_LEN, TAG_LEN};
        let (&version, rest) = self
            .0
            .split_first()
            .ok_or(crate::SealedValueError::Truncated)?;
        if version != WIRE_VERSION {
            return Err(crate::SealedValueError::UnknownCiphertextVersion(version));
        }
        match rest.len().checked_sub(NONCE_LEN + TAG_LEN) {
            Some(len) if len > 0 => Ok(len),
            _ => Err(crate::SealedValueError::Truncated),
        }
    }
}

impl AsRef<[u8]> for CipherText {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl From<Vec<u8>> for CipherText {
    fn from(bytes: Vec<u8>) -> Self {
        CipherText(Bytes::from(bytes))
    }
}

// =============================================================================
// Writing a leaf
// =============================================================================

/// Writes one leaf: a nonce, then the plaintext, then a closure that
/// encrypts it.
///
/// The builder only puts the bytes in order. The closure encrypts, returns
/// the ciphertext followed by its tag, and must bind [`WIRE_VERSION`] into
/// the AAD. The builder does not check that the nonce is unique, the
/// length of the tag, or that the bytes are encrypted.
#[derive(Default)]
pub(crate) struct CipherTextBuilder;

impl CipherTextBuilder {
    pub(crate) fn new() -> Self {
        Self
    }

    /// The nonce to put in the leaf.
    pub(crate) fn append_nonce<const N: usize>(self, nonce: Nonce<N>) -> NonceWritten<N> {
        NonceWritten(nonce)
    }
}

pub(crate) struct NonceWritten<const N: usize>(Nonce<N>);

impl<const N: usize> NonceWritten<N> {
    pub(crate) fn append_target_plaintext(
        self,
        plaintext: impl Into<Protected<Vec<u8>>>,
    ) -> PlaintextWritten<N> {
        PlaintextWritten(self.0, plaintext.into())
    }
}

pub(crate) struct PlaintextWritten<const N: usize>(Nonce<N>, Protected<Vec<u8>>);

impl<const N: usize> PlaintextWritten<N> {
    /// `f` takes the nonce and the plaintext, and returns the ciphertext
    /// and its tag.
    ///
    /// The nonce that `f` is given is the one this builder writes into the
    /// leaf. So a leaf cannot be encrypted under one nonce and store
    /// another.
    pub(crate) fn accepts_ciphertext_and_tag_ok<E>(
        self,
        f: impl FnOnce(&[u8; N], Vec<u8>) -> Result<Vec<u8>, E>,
    ) -> EncryptedWithTag<N, E> {
        let Self(nonce, plaintext) = self;
        let bytes = plaintext.map_ok(|plaintext| f(nonce.as_bytes(), plaintext));
        EncryptedWithTag { nonce, bytes }
    }
}

pub(crate) struct EncryptedWithTag<const N: usize, E> {
    nonce: Nonce<N>,
    bytes: Result<Protected<Vec<u8>>, E>,
}

impl<const N: usize, E> EncryptedWithTag<N, E> {
    pub(crate) fn build(self) -> Result<CipherText, E> {
        // SAFETY: `self.bytes` is the ciphertext and tag that the closure
        // returned, not plaintext, so taking it out of `Protected` exposes
        // no secret. The leaf is the result of the seal.
        let inner = self.bytes?.risky_unwrap();
        let mut bytes = BytesMut::with_capacity(1 + N + inner.len());
        bytes.extend([WIRE_VERSION]);
        bytes.extend(self.nonce.into_inner());
        bytes.extend(inner);
        Ok(CipherText(bytes.freeze()))
    }
}

// =============================================================================
// Reading a leaf
// =============================================================================

/// Reads one leaf: the version, then the nonce, then the ciphertext and
/// tag. The bytes may come from anyone, so every step refuses a buffer
/// that is too short, and none panics.
pub(crate) struct CipherTextReader(Bytes);

impl CipherTextReader {
    /// Read the version byte, and return a reader over the rest. Only that
    /// reader reads the nonce, so every decrypt checks the version first.
    ///
    /// Refuses an empty buffer, and any version other than
    /// [`WIRE_VERSION`]: after an unknown version, the layout of the rest
    /// is unknown. The byte is also bound into the leaf's AAD, so a changed
    /// version that reads still fails authentication.
    pub(crate) fn read_version(self) -> Result<VersionedReader, Unspecified> {
        let mut buf = self.0;
        if buf.is_empty() || buf.get_u8() != WIRE_VERSION {
            return Err(Unspecified);
        }
        Ok(VersionedReader(buf))
    }
}

/// A reader whose version has been read and accepted.
pub(crate) struct VersionedReader(Bytes);

impl VersionedReader {
    /// Read the `N`-byte nonce, and return it with a reader over the
    /// ciphertext and tag. A buffer of fewer than `N` bytes is refused.
    pub(crate) fn read_nonce<const N: usize>(
        self,
    ) -> Result<(Nonce<N>, CiphertextAndTagReader), Unspecified> {
        if self.0.len() < N {
            return Err(Unspecified);
        }
        let mut buf = self.0.take(N);
        let nonce: [u8; N] = array::from_fn(|_| buf.get_u8());
        Ok((
            Nonce::new(nonce),
            CiphertextAndTagReader(Protected::new(buf.into_inner().into())),
        ))
    }
}

pub(crate) struct CiphertextAndTagReader(Protected<Vec<u8>>);

impl CiphertextAndTagReader {
    /// `f` decrypts the ciphertext and tag in place, and returns the length
    /// of the plaintext at the front of the buffer. The plaintext is kept in
    /// a `Protected`.
    ///
    /// A backend decrypts in place and checks the tag afterwards. So when
    /// it refuses a leaf, the buffer may hold the plaintext of a genuine
    /// ciphertext with a changed tag. The buffer is wiped then too.
    pub(crate) fn accepts_plaintext_ok<E>(
        self,
        f: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Opened<E> {
        Opened(self.0.map_ok(|raw| {
            let mut raw = zeroize::Zeroizing::new(raw);
            let len = f(&mut raw)?;
            raw.truncate(len);
            Ok(core::mem::take(&mut *raw))
        }))
    }
}

/// The result of opening a leaf.
pub(crate) struct Opened<E>(Result<Protected<Vec<u8>>, E>);

impl<E> Opened<E> {
    /// The plaintext, if the leaf opened.
    pub(crate) fn read(self) -> Result<Protected<Vec<u8>>, E> {
        self.0
    }
}

#[cfg(test)]
mod tests;
