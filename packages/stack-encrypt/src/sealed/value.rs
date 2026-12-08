//! The sealed leaf: [`SealedValue`], and its byte layout.

use crate::sealed::ciphertext::CipherText;
use crate::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vitaminc_protected::OpaqueDebug;

/// A single sealed leaf: the ZeroKMS metadata needed to retrieve its data key
/// (`iv`, `tag`) plus the leaf's bytes, sealed under that key.
///
/// This is the only byte-format commitment the crate makes for *ciphertext* —
/// the container tree ([`StackCipherText`](crate::StackCipherText)) has no canonical encoding, so
/// callers that persist or transmit ciphertext serialise leaves and rebuild
/// the tree around them. Index terms are a separate commitment with their own
/// frozen encodings (see the
/// [index-term encodings](crate::index#byte-encodings)).
///
/// # Frozen byte encoding
///
/// [`to_bytes`](Self::to_bytes) / [`from_bytes`](Self::from_bytes) are the
/// canonical encoding — the one storage format every consumer (this crate,
/// the language bindings, anything reading a database column) agrees on.
/// The v1 layout:
///
/// | offset          | field              | size            | value |
/// |-----------------|--------------------|-----------------|-------|
/// | 0               | envelope version   | 1               | [`FORMAT_VERSION`](Self::FORMAT_VERSION) (`0x01`) |
/// | 1               | keyset id          | 16              | the ZeroKMS keyset the data key was minted under, raw UUID bytes |
/// | 17              | ZeroKMS `iv`       | 16              | identifies the data key for retrieval |
/// | 33              | `tag_len`          | 2               | length of `tag`, `u16` little-endian |
/// | 35              | ZeroKMS key `tag`  | `tag_len`       | required to retrieve the key |
/// | 35 + `tag_len`  | local ciphertext   | rest of buffer  | the sealed leaf: `version ‖ nonce ‖ ciphertext ‖ gcm_tag` |
///
/// The keyset id is what lets a leaf be opened without the caller saying
/// which keyset it belongs to: retrieving the data key needs the keyset,
/// and the leaf is self-describing so that a leaf lifted from a tree — what
/// a database column holds — is too.
///
/// The local ciphertext is itself a framed value. This crate owns that
/// layout too, and the layout has a version byte of its own. So the full
/// byte string nests two framings, each led by its own version byte:
///
/// ```text
/// ┌─ envelope (stack-encrypt, this table) ──────────────────────────────────────────────┐
/// │ version ‖ keyset_id ‖ iv ‖ tag_len ‖ tag ‖ ┌─ local ciphertext (stack-encrypt) ──────┐ │
/// │   0x01                                     │ version ‖ nonce ‖ ciphertext ‖ gcm_tag  │ │
/// │                                            └─────────────────────────────────────────┘ │
/// └─────────────────────────────────────────────────────────────────────────────────────┘
/// ```
///
/// Both version bytes and the keyset id are authenticated under the one GCM
/// tag, each bound by the layer that owns its framing: the envelope version
/// and the keyset id through this crate's leaf-AAD derivation,
/// `PAE("stack-encrypt/leaf", version, keyset_id, derived_aad, tag)`, and
/// the inner version through recipher-aead's `Context::for_leaf`, applied
/// by the leaf cipher to the AAD it is handed. Relabel either version
/// byte, or re-point the leaf at another keyset, in storage and the leaf
/// fails authentication rather than parsing under the wrong rules. Parsing
/// is structural only — nothing about a decoded leaf is trusted until it
/// decrypts.
///
/// The `serde` `Serialize`/`Deserialize` derives and
/// [`into_parts`](Self::into_parts) / [`from_parts`](Self::from_parts)
/// remain for callers that manage their own storage format; they carry the
/// same fields, but their wire form is the serialiser's, not a commitment
/// of this crate.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "SealedValueRepr")]
pub struct SealedValue {
    /// The keyset the data key was minted under; retrieval names it.
    pub(crate) keyset_id: Uuid,
    /// ZeroKMS IV: identifies the data key for retrieval.
    pub(crate) iv: stack_kms::Iv,
    /// ZeroKMS key tag: required to retrieve the key, and bound into the
    /// leaf's AAD so the ciphertext is tied to its data key.
    pub(crate) tag: Vec<u8>,
    /// The leaf sealed with AES-256-GCM under the data key:
    /// `version ‖ nonce ‖ ciphertext ‖ gcm_tag`.
    pub(crate) ciphertext: CipherText,
}

/// A [`SealedValue`] byte encoding failed to encode or decode. Purely
/// structural — a leaf that *decodes* has proven nothing about integrity
/// (that is the AEAD open's job); a leaf that fails here was never a valid
/// v1 encoding at all.
#[derive(Debug, PartialEq, Eq, thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum LeafBytesError {
    /// The leading version byte is not one this build knows how to parse.
    /// (A version this build *does* know, stamped on bytes sealed under a
    /// different version, passes here and fails authentication instead —
    /// the version byte is bound into the leaf AAD.)
    #[error("unknown sealed-leaf format version {0}")]
    #[diagnostic(
        code(stack_encrypt::leaf_version),
        help("The value was sealed by a newer build of stack-encrypt, or the bytes are not a sealed value.")
    )]
    UnknownVersion(u8),
    /// The buffer ends before the fixed-width fields, or before the key tag
    /// the `tag_len` field promises.
    #[error("sealed-leaf bytes are truncated")]
    #[diagnostic(code(stack_encrypt::leaf_truncated))]
    Truncated,
    /// The key tag does not fit the format's `u16` length field. Every
    /// construction site rejects an oversized tag — [`SealedValue::from_parts`]
    /// and `serde` deserialisation with this error, and the seal path (where a
    /// custom [`DataKeySource`](stack_kms::DataKeySource) could return one; real ZeroKMS tags are tens
    /// of bytes) by failing the encrypt — so a live `SealedValue` always
    /// encodes.
    #[error("key tag of {0} bytes exceeds the format's u16 length field")]
    #[diagnostic(code(stack_encrypt::leaf_tag_too_long))]
    TagTooLong(usize),
}

impl crate::ErrorPayload for LeafBytesError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        match self {
            Self::UnknownVersion(version) => payload([("version", (*version).into())]),
            Self::TagTooLong(len) => payload([("len", (*len).into())]),
            Self::Truncated => serde_json::Map::new(),
        }
    }
}

impl SealedValue {
    /// The version byte prefixing the frozen byte encoding
    /// ([`to_bytes`](Self::to_bytes)). Also bound into every leaf's AAD (the
    /// private `leaf_aad` derivation): bumping it re-keys authentication, so
    /// old leaves can never be relabelled as the new version (nor new as
    /// old).
    pub const FORMAT_VERSION: u8 = 1;

    /// Encode into the frozen v1 byte layout — see the type-level docs for
    /// the format. The inverse of [`from_bytes`](Self::from_bytes).
    ///
    /// Infallible: every way of building a `SealedValue` rejects a tag too
    /// long for the `u16` length field ([`LeafBytesError::TagTooLong`]), so a
    /// value that exists always encodes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write_fields(|bytes| out.extend_from_slice(bytes));
        out
    }

    /// How many bytes [`to_bytes`](Self::to_bytes) returns. The sum cannot
    /// overflow. The tag is at most `u16::MAX` bytes. The ciphertext is one
    /// allocation, so it is at most `isize::MAX` bytes.
    fn encoded_len(&self) -> usize {
        1 + 16 + self.iv.len() + 2 + self.tag.len() + self.ciphertext.as_ref().len()
    }

    /// Hand each field of the frozen v1 byte layout to `write`, in order.
    /// [`to_bytes`](Self::to_bytes) and the transport codec both write
    /// through this, so the two cannot differ.
    fn write_fields(&self, mut write: impl FnMut(&[u8])) {
        // Exact by the `tag_fits_length_field` check every construction site
        // applies — `from_parts`, serde deserialisation, and the seal path
        // (which guards against a `DataKeySource` returning an oversized tag).
        // The saturating fallback is unreachable, and asserted so in tests.
        let tag_len = u16::try_from(self.tag.len()).unwrap_or(u16::MAX);
        debug_assert_eq!(usize::from(tag_len), self.tag.len());
        write(&[Self::FORMAT_VERSION]);
        write(self.keyset_id.as_bytes());
        write(&self.iv);
        write(&tag_len.to_le_bytes());
        write(&self.tag);
        write(self.ciphertext.as_ref());
    }

    /// Decode the frozen v1 byte layout — the inverse of
    /// [`to_bytes`](Self::to_bytes). Structural only: a decoded leaf is
    /// untrusted bytes until it decrypts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeafBytesError> {
        const IV_LEN: usize = 16;

        let (&version, rest) = bytes.split_first().ok_or(LeafBytesError::Truncated)?;
        if version != Self::FORMAT_VERSION {
            return Err(LeafBytesError::UnknownVersion(version));
        }
        if rest.len() < 16 + IV_LEN + 2 {
            return Err(LeafBytesError::Truncated);
        }
        let (keyset_bytes, rest) = rest.split_at(16);
        let keyset_id = Uuid::from_slice(keyset_bytes).map_err(|_| LeafBytesError::Truncated)?;
        let (iv_bytes, rest) = rest.split_at(IV_LEN);
        let mut iv: stack_kms::Iv = [0; IV_LEN];
        iv.copy_from_slice(iv_bytes);
        let (tag_len_bytes, rest) = rest.split_at(2);
        let tag_len = usize::from(u16::from_le_bytes([tag_len_bytes[0], tag_len_bytes[1]]));
        if rest.len() < tag_len {
            return Err(LeafBytesError::Truncated);
        }
        let (tag, ciphertext) = rest.split_at(tag_len);
        Ok(Self {
            keyset_id,
            iv,
            tag: tag.to_vec(),
            ciphertext: CipherText::from(ciphertext.to_vec()),
        })
    }

    /// The one invariant that makes [`to_bytes`](Self::to_bytes) infallible:
    /// the key tag must fit the format's `u16` length field.
    pub(crate) fn tag_fits_length_field(tag: &[u8]) -> Result<(), LeafBytesError> {
        if tag.len() > usize::from(u16::MAX) {
            return Err(LeafBytesError::TagTooLong(tag.len()));
        }
        Ok(())
    }

    /// Rebuild a leaf from its persisted parts — the inverse of
    /// [`into_parts`](Self::into_parts).
    ///
    /// Fails with [`LeafBytesError::TagTooLong`] if `tag` does not fit the
    /// byte format's `u16` length field. Structural only: nothing about the
    /// parts is trusted until the leaf decrypts.
    pub fn from_parts(
        keyset_id: Uuid,
        iv: stack_kms::Iv,
        tag: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Self, LeafBytesError> {
        Self::tag_fits_length_field(&tag)?;
        Ok(Self {
            keyset_id,
            iv,
            tag,
            ciphertext: CipherText::from(ciphertext),
        })
    }

    /// Decompose into `(keyset_id, iv, tag, ciphertext)` for persistence.
    pub fn into_parts(self) -> (Uuid, stack_kms::Iv, Vec<u8>, Vec<u8>) {
        (
            self.keyset_id,
            self.iv,
            self.tag,
            self.ciphertext.as_ref().to_vec(),
        )
    }

    /// The keyset this leaf's data key was minted under, and so the one it
    /// is retrieved from. Authenticated: a leaf re-pointed at another
    /// keyset fails to open.
    pub fn keyset_id(&self) -> Uuid {
        self.keyset_id
    }

    /// The ZeroKMS IV identifying this leaf's data key.
    pub fn iv(&self) -> &stack_kms::Iv {
        &self.iv
    }

    /// The ZeroKMS key tag.
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// The sealed bytes (`version ‖ nonce ‖ ciphertext ‖ gcm_tag`).
    pub fn ciphertext(&self) -> &[u8] {
        self.ciphertext.as_ref()
    }
}

impl Clone for SealedValue {
    fn clone(&self) -> Self {
        Self {
            keyset_id: self.keyset_id,
            iv: self.iv,
            tag: self.tag.clone(),
            ciphertext: CipherText::from(self.ciphertext.as_ref().to_vec()),
        }
    }
}

/// The transport codec writes a sealed value as its frozen v1 byte layout,
/// the bytes [`SealedValue::to_bytes`] returns, straight into its output.
/// So a tree of sealed values is encoded as it is, with no second tree of
/// byte strings. To read one back, give [`SealedValue::from_bytes`] to
/// [`decode_ciphertext_with`](recipher_frame::decode_ciphertext_with) as the
/// leaf reader.
impl recipher_frame::EncodeLeaf for SealedValue {
    fn leaf_len(&self) -> usize {
        self.encoded_len()
    }

    fn write_leaf(&self, out: &mut recipher_frame::LeafWriter<'_>) {
        self.write_fields(|bytes| out.write(bytes));
    }
}

/// [`SealedValue::from_bytes`] as a std conversion — the same decoder, for
/// callers who prefer the std trait.
impl TryFrom<&[u8]> for SealedValue {
    type Error = LeafBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// Deserialisation shadow for [`SealedValue`]: `serde` bypasses
/// [`SealedValue::from_parts`], so the tag-length invariant
/// [`to_bytes`](SealedValue::to_bytes) relies on is re-checked here. Same
/// field names as the derive, so the wire form is unchanged.
#[derive(Deserialize)]
#[serde(rename = "SealedValue")]
struct SealedValueRepr {
    keyset_id: Uuid,
    iv: stack_kms::Iv,
    tag: Vec<u8>,
    ciphertext: CipherText,
}

impl TryFrom<SealedValueRepr> for SealedValue {
    type Error = LeafBytesError;

    fn try_from(repr: SealedValueRepr) -> Result<Self, Self::Error> {
        let SealedValueRepr {
            keyset_id,
            iv,
            tag,
            ciphertext,
        } = repr;
        Self::tag_fits_length_field(&tag)?;
        Ok(Self {
            keyset_id,
            iv,
            tag,
            ciphertext,
        })
    }
}

/// One opaque ciphertext, with no exposed structural node variants.
///
/// Its bytes are exactly the existing [`SealedValue`] v1 envelope. Parsing
/// validates the envelope shape, not authenticity; only decryption authenticates
/// it. No new storage framing or cryptographic context is introduced.
#[derive(Clone, OpaqueDebug)]
pub struct Ciphertext(pub(crate) SealedValue);
impl Ciphertext {
    /// Encode the existing canonical sealed-leaf storage format.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }
    /// Parse that format. Authentication occurs only when decrypting.
    ///
    /// # Errors
    /// Rejects truncated envelopes, unsupported versions and invalid lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeafBytesError> {
        SealedValue::from_bytes(bytes).map(Self)
    }
    /// The key provider's tag carried by the envelope, read without
    /// decrypting. This is the ZeroKMS key tag, not the AEAD tag, and it is
    /// untrusted metadata until a successful opening.
    pub fn key_tag(&self) -> &[u8] {
        self.0.tag()
    }
    // Any tree other than one leaf is a shape refusal, not tampering.
    pub(crate) fn from_tree(tree: crate::StackCipherText) -> Result<Self, Error> {
        match tree {
            crate::StackCipherText::Single(leaf) => Ok(Self(leaf)),
            _ => Err(Error::OpenedType {
                expected: "a single ciphertext",
            }),
        }
    }
}
/// The one sealed leaf, as a tree of leaves holds it. The bytes are the
/// same: this is how a caller holding a `StackCipherText::Single` from
/// [`KeysetCipher::encrypt_tree`](crate::KeysetCipher::encrypt_tree) opens it
/// through the owned API.
impl From<SealedValue> for Ciphertext {
    fn from(leaf: SealedValue) -> Self {
        Self(leaf)
    }
}
impl From<Ciphertext> for SealedValue {
    fn from(ciphertext: Ciphertext) -> Self {
        ciphertext.0
    }
}
/// Human-readable formats store the canonical bytes as padded standard
/// Base64; binary formats store them as bytes.
impl serde::Serialize for Ciphertext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_bytes();
        if serializer.is_human_readable() {
            serializer.serialize_str(&crate::index::json::base64(&bytes))
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}
impl<'de> serde::Deserialize<'de> for Ciphertext {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Ciphertext;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sealed ciphertext as Base64 text or bytes")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Ciphertext, E> {
                let bytes = crate::index::json::unbase64(text).map_err(E::custom)?;
                self.visit_bytes(&bytes)
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Ciphertext, E> {
                Ciphertext::from_bytes(bytes).map_err(E::custom)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Ciphertext, A::Error> {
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
}
