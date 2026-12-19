//! `aws-lc-rs` backend for AES-256-GCM.

use aws_lc_rs::aead::{Aad as LcAad, LessSafeKey, Nonce as LcNonce, UnboundKey, AES_256_GCM};
use recipher_aead::Unspecified;
use zeroize::Zeroize;

/// The AES-GCM tag length.
const TAG_LEN: usize = 16;

pub(crate) struct CipherKey(LessSafeKey);

impl CipherKey {
    pub(crate) fn new(key_bytes: &[u8; 32]) -> Result<Self, Unspecified> {
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes.as_ref()).map_err(|_| Unspecified)?;
        Ok(Self(LessSafeKey::new(unbound)))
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
        let sealed = self.seal_unwiped(nonce, aad, in_out);
        if sealed.is_err() {
            in_out.zeroize();
        }
        sealed
    }

    fn seal_unwiped(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut Vec<u8>,
    ) -> Result<(), Unspecified> {
        reserve_tag(in_out);
        let nonce = LcNonce::try_assume_unique_for_key(nonce).map_err(|_| Unspecified)?;
        self.0
            .seal_in_place_append_tag(nonce, LcAad::from(aad), in_out)
            .map_err(|_| Unspecified)?;
        Ok(())
    }

    /// Decrypts `in_out` (ciphertext || tag) in place. Returns the plaintext
    /// length — `in_out[..len]` is the plaintext after the call.
    pub(crate) fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let nonce = LcNonce::try_assume_unique_for_key(nonce).map_err(|_| Unspecified)?;
        self.0
            .open_in_place(nonce, LcAad::from(aad), in_out)
            .map(|plaintext| plaintext.len())
            .map_err(|_| Unspecified)
    }
}

/// Make room in `buf` for the tag without leaving its plaintext behind.
///
/// aws-lc-rs appends the tag's space to the buffer before it encrypts, while
/// the buffer still holds plaintext. If the buffer has no room, the `Vec`
/// moves, and the block it leaves is freed with the plaintext in it. So the
/// room is made here first, and the old block is wiped before it is freed.
fn reserve_tag(buf: &mut Vec<u8>) {
    if buf.capacity() - buf.len() < TAG_LEN {
        let mut grown = Vec::with_capacity(buf.len() + TAG_LEN);
        grown.extend_from_slice(buf);
        // Zeroes the whole allocation, spare capacity too, then clears it.
        buf.zeroize();
        *buf = grown;
    }
}

#[cfg(test)]
mod tests {
    use super::{reserve_tag, TAG_LEN};

    #[test]
    fn a_full_buffer_gains_room_for_the_tag_and_keeps_its_bytes() {
        let mut buf = b"plaintext".to_vec();
        buf.shrink_to_fit();
        reserve_tag(&mut buf);
        assert_eq!(buf, b"plaintext", "the bytes should be unchanged");
        assert!(
            buf.capacity() - buf.len() >= TAG_LEN,
            "there should be room for the tag, capacity {}",
            buf.capacity()
        );
    }

    #[test]
    fn a_buffer_with_room_is_not_moved() {
        let mut buf = Vec::with_capacity(9 + TAG_LEN);
        buf.extend_from_slice(b"plaintext");
        let before = buf.as_ptr();
        reserve_tag(&mut buf);
        assert_eq!(buf.as_ptr(), before, "a buffer with room should stay put");
    }
}
