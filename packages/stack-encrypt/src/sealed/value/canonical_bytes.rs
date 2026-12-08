//! The canonical bytes of a [`SealedValue`]: the frozen v1 byte layout, and
//! that layout as a `serde` field.
//!
//! [`SealedValue::to_bytes`] and [`SealedValue::from_bytes`] write and read
//! the layout through this module. The type-level docs of [`SealedValue`]
//! describe it.
//!
//! [`serialize`] and [`deserialize`] are the `serde` form of a
//! `SealedValue`. A human-readable format, such as JSON, writes the bytes
//! as padded standard Base64 text. A binary format writes them as bytes. A
//! binary format can also read the bytes back from a sequence of integers.
//!
//! The read checks the layout of the bytes only. The value is
//! authenticated when it decrypts.

use super::{SealedValue, SealedValueError, SealedValueRepr};
use crate::sealed::ciphertext::CipherText;
use uuid::Uuid;

/// How many bytes the ZeroKMS `iv` takes in the layout.
const IV_LEN: usize = 16;

/// The canonical bytes of `value`: the frozen v1 byte layout.
///
/// This cannot fail. Every way of building a [`SealedValue`] refuses a tag
/// too long for the `u16` length field ([`SealedValueError::TagTooLong`]).
pub(super) fn encode(value: &SealedValue) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(value));
    write_fields(value, |bytes| out.extend_from_slice(bytes));
    out
}

/// How many bytes [`encode`] returns. The sum cannot overflow. The tag is
/// at most `u16::MAX` bytes. The ciphertext is one allocation, so it is at
/// most `isize::MAX` bytes.
pub(super) fn encoded_len(value: &SealedValue) -> usize {
    1 + 16 + value.iv.len() + 2 + value.tag.len() + value.ciphertext.as_ref().len()
}

/// Hand each field of the frozen v1 byte layout to `write`, in order.
/// [`encode`] and the transport codec both write through this, so the two
/// cannot differ.
pub(super) fn write_fields(value: &SealedValue, mut write: impl FnMut(&[u8])) {
    // Exact by the `tag_fits_length_field` check every construction site
    // applies — `from_parts`, serde deserialisation, and the seal path
    // (which guards against a `DataKeySource` returning an oversized tag).
    // The saturating fallback is unreachable, and asserted so in tests.
    let tag_len = u16::try_from(value.tag.len()).unwrap_or(u16::MAX);
    debug_assert_eq!(usize::from(tag_len), value.tag.len());
    write(&[SealedValue::FORMAT_VERSION]);
    write(value.keyset_id.as_bytes());
    write(&value.iv);
    write(&tag_len.to_le_bytes());
    write(&value.tag);
    write(value.ciphertext.as_ref());
}

/// Read a [`SealedValue`] from the frozen v1 byte layout: the inverse of
/// [`encode`]. The read checks the layout only. A decoded value is
/// untrusted bytes until it decrypts.
///
/// # Errors
///
/// [`SealedValueError::UnknownVersion`] for another version byte, and
/// [`SealedValueError::Truncated`] for bytes that end before the layout does.
pub(super) fn decode(bytes: &[u8]) -> Result<SealedValue, SealedValueError> {
    let (&version, rest) = bytes.split_first().ok_or(SealedValueError::Truncated)?;
    if version != SealedValue::FORMAT_VERSION {
        return Err(SealedValueError::UnknownVersion(version));
    }
    if rest.len() < 16 + IV_LEN + 2 {
        return Err(SealedValueError::Truncated);
    }
    let (keyset_bytes, rest) = rest.split_at(16);
    let keyset_id = Uuid::from_slice(keyset_bytes).map_err(|_| SealedValueError::Truncated)?;
    let (iv_bytes, rest) = rest.split_at(IV_LEN);
    let mut iv: stack_kms::Iv = [0; IV_LEN];
    iv.copy_from_slice(iv_bytes);
    let (tag_len_bytes, rest) = rest.split_at(2);
    let tag_len = usize::from(u16::from_le_bytes([tag_len_bytes[0], tag_len_bytes[1]]));
    if rest.len() < tag_len {
        return Err(SealedValueError::Truncated);
    }
    let (tag, ciphertext) = rest.split_at(tag_len);
    Ok(SealedValue {
        keyset_id,
        iv,
        tag: tag.to_vec(),
        ciphertext: CipherText::from(ciphertext.to_vec()),
    })
}

/// Write the canonical bytes of `value`. A human-readable format gets
/// padded standard Base64 text. A binary format gets bytes.
///
/// # Errors
///
/// Returns the serializer's error.
pub(super) fn serialize<S: serde::Serializer>(
    value: &SealedValue,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let bytes = encode(value);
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
/// A human-readable format can also give the older form: an object of the
/// four parts. A binary format cannot, because most binary formats do not
/// say whether the next item is bytes or a struct.
///
/// # Errors
///
/// Fails when the text is not Base64, when the bytes are not the layout of
/// a sealed value, or when the input has another type.
pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SealedValue, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = SealedValue;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a sealed value as Base64 text or bytes")
        }
        fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<SealedValue, E> {
            let bytes = crate::index::json::unbase64(text).map_err(E::custom)?;
            self.visit_bytes(&bytes)
        }
        fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<SealedValue, E> {
            decode(bytes).map_err(E::custom)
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
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<SealedValue, A::Error> {
            use serde::de::Error as _;
            use serde::Deserialize as _;
            let parts =
                SealedValueRepr::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            SealedValue::try_from(parts).map_err(A::Error::custom)
        }
    }
    if deserializer.is_human_readable() {
        // Text is the canonical bytes. An object is the older form.
        deserializer.deserialize_any(V)
    } else {
        deserializer.deserialize_bytes(V)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};

    /// A sealed value with a tag of three bytes and a ciphertext of four.
    fn sealed() -> SealedValue {
        SealedValue::from_parts(
            Uuid::from_bytes([7; 16]),
            [9; IV_LEN],
            vec![1, 2, 3],
            vec![4, 5, 6, 7],
        )
        .unwrap()
    }

    /// The layout of [`sealed`], written out by hand.
    fn layout() -> Vec<u8> {
        let mut bytes = vec![SealedValue::FORMAT_VERSION];
        bytes.extend([7; 16]);
        bytes.extend([9; IV_LEN]);
        bytes.extend([3, 0]);
        bytes.extend([1, 2, 3]);
        bytes.extend([4, 5, 6, 7]);
        bytes
    }

    mod the_layout {
        use super::*;

        #[test]
        fn is_version_keyset_iv_tag_length_tag_and_ciphertext() {
            assert_eq!(encode(&sealed()), layout(), "the bytes are the v1 layout");
        }

        #[test]
        fn has_the_length_that_encoded_len_gives() {
            assert_eq!(
                encoded_len(&sealed()),
                layout().len(),
                "the length is counted without writing the bytes"
            );
        }

        #[test]
        fn reads_back_to_the_same_bytes() {
            let read = decode(&layout()).unwrap();
            assert_eq!(encode(&read), layout(), "decode is the inverse of encode");
        }

        #[test]
        fn is_what_to_bytes_and_from_bytes_use() {
            assert_eq!(sealed().to_bytes(), layout(), "to_bytes writes the layout");
            let read = SealedValue::from_bytes(&layout()).unwrap();
            assert_eq!(read.to_bytes(), layout(), "from_bytes reads the layout");
        }
    }

    mod given_bytes_that_are_not_the_layout {
        use super::*;

        #[test]
        fn no_bytes_are_truncated() {
            assert_eq!(
                decode(&[]).unwrap_err(),
                SealedValueError::Truncated,
                "an empty buffer has no version byte"
            );
        }

        #[test]
        fn another_version_is_refused() {
            let mut bytes = layout();
            bytes[0] = 2;
            assert_eq!(
                decode(&bytes).unwrap_err(),
                SealedValueError::UnknownVersion(2),
                "the version byte is checked first"
            );
        }

        #[test]
        fn a_tag_longer_than_the_rest_is_truncated() {
            let mut bytes = layout();
            // The tag length is the two bytes after the version, the keyset
            // and the iv.
            bytes[1 + 16 + IV_LEN] = 200;
            assert_eq!(
                decode(&bytes).unwrap_err(),
                SealedValueError::Truncated,
                "the tag length names more bytes than there are"
            );
        }
    }

    mod the_serde_form {
        use super::*;

        #[test]
        fn a_human_readable_format_gets_padded_base64_text() {
            let json = serde_json::to_value(sealed()).unwrap();
            assert_eq!(
                json,
                serde_json::Value::String(Base64::encode_string(&layout())),
                "JSON holds the bytes as Base64 text"
            );
        }

        #[test]
        fn base64_text_reads_back() {
            let json = serde_json::Value::String(Base64::encode_string(&layout()));
            let read: SealedValue = serde_json::from_value(json).unwrap();
            assert_eq!(
                read.to_bytes(),
                layout(),
                "the text reads back to the value"
            );
        }

        #[test]
        fn a_binary_format_gets_the_bytes() {
            let packed = rmp_serde::to_vec(&sealed()).unwrap();
            assert!(
                packed.ends_with(&layout()) && packed.len() <= layout().len() + 3,
                "MessagePack holds the bytes after a short header, got: {packed:?}"
            );
            let read: SealedValue = rmp_serde::from_slice(&packed).unwrap();
            assert_eq!(
                read.to_bytes(),
                layout(),
                "the bytes read back to the value"
            );
        }

        #[test]
        fn a_sequence_of_integers_reads_back() {
            let as_sequence = rmp_serde::to_vec(&layout()).unwrap();
            let read: SealedValue = rmp_serde::from_slice(&as_sequence).unwrap();
            assert_eq!(read.to_bytes(), layout(), "a sequence of bytes is read too");
        }

        #[test]
        fn text_that_is_not_base64_is_refused() {
            let refused = serde_json::from_str::<SealedValue>("\"not base64!\"");
            assert!(refused.is_err(), "text that is not Base64 does not read");
        }

        #[test]
        fn base64_of_bytes_that_are_not_the_layout_is_refused() {
            let json = serde_json::Value::String(Base64::encode_string(&[2, 0, 0]));
            let refused = serde_json::from_value::<SealedValue>(json);
            assert!(refused.is_err(), "bytes of another version do not read");
        }

        #[test]
        fn the_older_object_of_four_parts_reads_back() {
            let older = serde_json::json!({
                "keyset_id": Uuid::from_bytes([7; 16]),
                "iv": vec![9u8; IV_LEN],
                "tag": [1, 2, 3],
                "ciphertext": [4, 5, 6, 7],
            });
            let read: SealedValue = serde_json::from_value(older).unwrap();
            assert_eq!(
                read.to_bytes(),
                layout(),
                "the older form reads to the same value"
            );
        }

        #[test]
        fn another_json_type_is_refused() {
            let refused = serde_json::from_str::<SealedValue>("42");
            assert!(refused.is_err(), "a number is not a sealed value");
        }
    }
}
