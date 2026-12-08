//! The canonical bytes of a [`SealedValue`], as a `serde` field.
//!
//! A `SealedValue` serialises as a struct of its four parts. This module
//! writes the canonical bytes instead: the bytes that
//! [`SealedValue::to_bytes`] returns. Name it on the field with
//! `#[serde(with = ..)]`:
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use stack_encrypt::SealedValue;
//!
//! #[derive(Serialize, Deserialize)]
//! struct User {
//!     #[serde(with = "stack_encrypt::sealed::canonical_bytes")]
//!     email: SealedValue,
//! }
//! ```
//!
//! A human-readable format, such as JSON, writes the bytes as padded
//! standard Base64 text. A binary format writes them as bytes. A binary
//! format can also read the bytes back from a sequence of integers.
//!
//! The read checks the layout of the bytes only. The value is
//! authenticated when it decrypts.

use super::SealedValue;

/// Write the canonical bytes of `value`. A human-readable format gets
/// padded standard Base64 text. A binary format gets bytes.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: serde::Serializer>(
    value: &SealedValue,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let bytes = value.to_bytes();
    if serializer.is_human_readable() {
        serializer.serialize_str(&crate::index::json::base64(&bytes))
    } else {
        serializer.serialize_bytes(&bytes)
    }
}

/// Read a [`SealedValue`] from its canonical bytes. A human-readable format
/// gives padded standard Base64 text. A binary format gives bytes, or a
/// sequence of integers.
///
/// # Errors
///
/// Fails when the text is not Base64, when the bytes are not the layout of
/// a sealed value, or when the input has another type.
pub fn deserialize<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SealedValue, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = SealedValue;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a sealed ciphertext as Base64 text or bytes")
        }
        fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<SealedValue, E> {
            let bytes = crate::index::json::unbase64(text).map_err(E::custom)?;
            self.visit_bytes(&bytes)
        }
        fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<SealedValue, E> {
            SealedValue::from_bytes(bytes).map_err(E::custom)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<SealedValue, A::Error> {
            // The hint is a length the input declares, unchecked: a few
            // bytes can declare billions. Reserve at most a typical
            // envelope's worth and let a longer one grow as it is read.
            let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(256));
            while let Some(byte) = seq.next_element::<u8>()? {
                bytes.push(byte);
            }
            self.visit_bytes(&bytes)
        }
    }
    if deserializer.is_human_readable() {
        deserializer.deserialize_str(V)
    } else {
        deserializer.deserialize_bytes(V)
    }
}
