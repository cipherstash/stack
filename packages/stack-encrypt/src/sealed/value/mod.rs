//! The sealed leaf: [`SealedValue`], and its byte layout.

mod canonical_bytes;
pub(super) mod visitor;

use crate::sealed::ciphertext::CipherText;
use crate::Error;
use recipher_aead::output::SealedLeaf;
use recipher_aead::plaintext::ValueKind;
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
/// # `serde`
///
/// A `SealedValue` serialises as the canonical bytes. A human-readable
/// format, such as JSON, writes them as padded standard Base64 text. A
/// binary format writes them as bytes. So a record with a `SealedValue`
/// field that derives `Serialize` needs no attribute, and no call to
/// [`to_bytes`](Self::to_bytes).
///
/// A human-readable format also reads the older form: an object of the
/// four parts `keyset_id`, `iv`, `tag` and `ciphertext`.
///
/// [`into_parts`](Self::into_parts) and [`from_parts`](Self::from_parts)
/// are for callers that manage their own format.
///
/// `Debug` ([`OpaqueDebug`]) prints the keyset. It hides the sealed bytes.
/// It also hides the ZeroKMS `iv` and `tag`. Those two retrieve the data
/// key.
#[derive(OpaqueDebug)]
pub struct SealedValue {
    /// The keyset the data key was minted under; retrieval names it.
    #[non_sensitive]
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
pub enum SealedValueError {
    /// The leading version byte is not one this build knows how to parse.
    /// (A version this build *does* know, stamped on bytes sealed under a
    /// different version, passes here and fails authentication instead —
    /// the version byte is bound into the leaf AAD.)
    #[error("unknown sealed value format version {0}")]
    #[diagnostic(
        code(stack_encrypt::sealed_version),
        help("The value was sealed by a newer build of stack-encrypt, or the bytes are not a sealed value.")
    )]
    UnknownVersion(u8),
    /// The buffer ends before the fixed-width fields, or before the key tag
    /// the `tag_len` field promises.
    #[error("sealed value bytes are truncated")]
    #[diagnostic(code(stack_encrypt::sealed_truncated))]
    Truncated,
    /// The key tag does not fit the format's `u16` length field. Every
    /// construction site rejects an oversized tag — [`SealedValue::from_parts`]
    /// and `serde` deserialisation with this error, and the seal path (where a
    /// custom [`DataKeySource`](stack_kms::DataKeySource) could return one; real ZeroKMS tags are tens
    /// of bytes) by failing the encrypt — so a live `SealedValue` always
    /// encodes.
    #[error("key tag of {0} bytes exceeds the format's u16 length field")]
    #[diagnostic(code(stack_encrypt::sealed_tag_too_long))]
    TagTooLong(usize),
    /// The version byte of the local ciphertext is not one this build
    /// knows how to read. [`SealedValue::from_bytes`] does not read this
    /// byte. A typed [`Ciphertext`](crate::output::Ciphertext) reads it,
    /// to find the length of the plaintext.
    #[error("unknown local ciphertext version {0}")]
    #[diagnostic(
        code(stack_encrypt::sealed_ciphertext_version),
        help("The value was sealed by a newer build of stack-encrypt, or the bytes are not a sealed value.")
    )]
    UnknownCiphertextVersion(u8),
    /// The plaintext sealed in the value is `len` bytes long, and no
    /// value of `kind` seals to a plaintext of that length. So the value
    /// is not a value of the type that a typed
    /// [`Ciphertext`](crate::output::Ciphertext) names.
    #[error("a sealed plaintext of {len} bytes is not a value of the kind {kind}")]
    #[diagnostic(
        code(stack_encrypt::sealed_plaintext_length),
        help("Name the type that the value was sealed as.")
    )]
    PlaintextLength {
        /// The kind of the type that the caller named.
        kind: ValueKind,
        /// The length of the sealed plaintext.
        len: usize,
    },
}

impl crate::ErrorPayload for SealedValueError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        match self {
            Self::UnknownVersion(version) => payload([("version", (*version).into())]),
            Self::TagTooLong(len) => payload([("len", (*len).into())]),
            Self::Truncated => serde_json::Map::new(),
            Self::UnknownCiphertextVersion(version) => payload([("version", (*version).into())]),
            Self::PlaintextLength { kind, len } => {
                payload([("kind", kind.name().into()), ("len", (*len).into())])
            }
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
    /// long for the `u16` length field ([`SealedValueError::TagTooLong`]), so a
    /// value that exists always encodes.
    pub fn to_bytes(&self) -> Vec<u8> {
        canonical_bytes::encode(self)
    }

    /// Decode the frozen v1 byte layout — the inverse of
    /// [`to_bytes`](Self::to_bytes). Structural only: a decoded leaf is
    /// untrusted bytes until it decrypts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedValueError> {
        canonical_bytes::decode(bytes)
    }

    /// The one invariant that makes [`to_bytes`](Self::to_bytes) infallible:
    /// the key tag must fit the format's `u16` length field.
    pub(crate) fn tag_fits_length_field(tag: &[u8]) -> Result<(), SealedValueError> {
        if tag.len() > usize::from(u16::MAX) {
            return Err(SealedValueError::TagTooLong(tag.len()));
        }
        Ok(())
    }

    /// Rebuild a leaf from its persisted parts — the inverse of
    /// [`into_parts`](Self::into_parts).
    ///
    /// Fails with [`SealedValueError::TagTooLong`] if `tag` does not fit the
    /// byte format's `u16` length field. Structural only: nothing about the
    /// parts is trusted until the leaf decrypts.
    pub fn from_parts(
        keyset_id: Uuid,
        iv: stack_kms::Iv,
        tag: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Self, SealedValueError> {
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

    /// Take the one leaf out of a tree. Any other tree is a shape refusal,
    /// not tampering.
    pub(crate) fn from_tree(tree: crate::StackCipherText) -> Result<Self, Error> {
        match tree {
            crate::StackCipherText::Single(leaf) => Ok(leaf),
            _ => Err(Error::OpenedType {
                expected: "a single ciphertext",
            }),
        }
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
        canonical_bytes::encoded_len(self)
    }

    fn write_leaf(&self, out: &mut recipher_frame::LeafWriter<'_>) {
        canonical_bytes::write_fields(self, |bytes| out.write(bytes));
    }
}

/// A sealed value reads the length of its leaf before it was sealed, from
/// its local ciphertext, without the key. So a typed
/// [`Ciphertext`](crate::output::Ciphertext) can check that length against
/// its plaintext type.
///
/// The length is exact. The local ciphertext is AES-256-GCM, wire version
/// 2: a version byte, a nonce, the sealed leaf, and a tag. The cipher adds
/// no padding, so the sealed leaf is as long as the leaf.
/// [`unsealed_len`](SealedLeaf::unsealed_len) never returns `None`.
///
/// The typed null of a fixed-width kind is part of the leaf before it is
/// sealed. So the null is as long as a value of the kind. A local
/// ciphertext of another version is refused with
/// [`SealedValueError::UnknownCiphertextVersion`].
///
/// See the module docs of [`output`](crate::output) for an example that
/// reads a stored value back as a `Ciphertext`.
impl SealedLeaf for SealedValue {
    type Error = SealedValueError;

    fn unsealed_len(&self) -> Result<Option<usize>, SealedValueError> {
        self.ciphertext.unsealed_len().map(Some)
    }

    fn length_error(kind: ValueKind, len: usize) -> SealedValueError {
        SealedValueError::PlaintextLength { kind, len }
    }
}

/// [`SealedValue::from_bytes`] as a std conversion — the same decoder, for
/// callers who prefer the std trait.
impl TryFrom<&[u8]> for SealedValue {
    type Error = SealedValueError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// The canonical bytes: Base64 text in a human-readable format, bytes in a
/// binary one.
impl Serialize for SealedValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        canonical_bytes::serialize(self, serializer)
    }
}

/// Reads the canonical bytes. A human-readable format also reads the older
/// form, an object of the four parts.
impl<'de> Deserialize<'de> for SealedValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        canonical_bytes::deserialize(deserializer)
    }
}

/// The older `serde` form of a [`SealedValue`]: an object of its four
/// parts. Only a human-readable format reads it. The conversion checks the
/// length of the tag, as [`SealedValue::from_parts`] does.
#[derive(Deserialize)]
#[serde(rename = "SealedValue")]
pub(super) struct SealedValueRepr {
    keyset_id: Uuid,
    iv: stack_kms::Iv,
    tag: Vec<u8>,
    ciphertext: CipherText,
}

impl TryFrom<SealedValueRepr> for SealedValue {
    type Error = SealedValueError;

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
