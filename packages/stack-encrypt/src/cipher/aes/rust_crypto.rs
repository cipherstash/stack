//! RustCrypto `aes-gcm` backend for AES-256-GCM.

use aes_gcm::aead::{AeadInPlace, KeyInit, Tag};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use recipher_aead::Unspecified;
use zeroize::Zeroize;

/// The AES-GCM tag length. This backend splits the tag off the buffer
/// itself; `aws-lc-rs` handles the tag internally, so only this backend
/// needs the constant.
const TAG_LEN: usize = 16;

pub(crate) struct CipherKey(Aes256Gcm);

impl CipherKey {
    pub(crate) fn new(key_bytes: &[u8; 32]) -> Result<Self, Unspecified> {
        let key = Key::<Aes256Gcm>::from_slice(key_bytes);
        Ok(Self(Aes256Gcm::new(key)))
    }

    /// Encrypts `in_out` in place and appends the authentication tag.
    ///
    /// On an error, `in_out` is wiped and cleared, so no plaintext is left
    /// in a buffer the caller then drops.
    pub(crate) fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut Vec<u8>,
    ) -> Result<(), Unspecified> {
        let sealed = match <&[u8; super::NONCE_LEN]>::try_from(nonce) {
            Ok(nonce) => self
                .0
                .encrypt_in_place(Nonce::from_slice(nonce), aad, in_out)
                .map_err(|_| Unspecified),
            Err(_) => Err(Unspecified),
        };
        if sealed.is_err() {
            in_out.zeroize();
        }
        sealed
    }

    /// Decrypts `in_out` (ciphertext || tag) in place. Returns the plaintext
    /// length — `in_out[..len]` is the plaintext after the call. The tag bytes
    /// at the tail are left untouched.
    pub(crate) fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let plaintext_len = in_out.len().checked_sub(TAG_LEN).ok_or(Unspecified)?;
        let nonce: &[u8; super::NONCE_LEN] = nonce.try_into().map_err(|_| Unspecified)?;
        let nonce = Nonce::from_slice(nonce);
        let (ciphertext, tag_bytes) = in_out.split_at_mut(plaintext_len);
        let tag = Tag::<Aes256Gcm>::from_slice(tag_bytes);
        self.0
            .decrypt_in_place_detached(nonce, aad, ciphertext, tag)
            .map_err(|_| Unspecified)?;
        Ok(plaintext_len)
    }
}
