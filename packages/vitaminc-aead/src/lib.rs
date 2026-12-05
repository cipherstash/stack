// These definitions precede the README so rustdoc links to the version being built.
// The README supplies published-API URLs for GitHub. See docs/documentation.md.
//! [`AsyncCipher`]: crate::AsyncCipher
//! [`CipherText`]: crate::CipherText
//! [`Cipher`]: crate::Cipher
//! [`ContextTag`]: crate::ContextTag
//! [`Decrypt`]: trait@crate::Decrypt
//! [`Encrypt`]: trait@crate::Encrypt
//! [`FrameWriter`]: crate::FrameWriter
//! [`Frame`]: crate::Frame
//! [`IntoAad`]: crate::IntoAad
//! [`LeafTypeAad`]: crate::LeafTypeAad
//! [`PassthroughFrame`]: crate::PassthroughFrame
//! [`Scalar`]: trait@crate::Scalar
//! [`Sink::passthrough`]: crate::Sink::passthrough
//! [`Sink`]: crate::Sink
//! [`Tee`]: crate::Tee
//! [`Unspecified`]: crate::Unspecified
//! [`decrypt_async`]: crate::decrypt_async
//! [`decrypt_into`]: crate::decrypt_into
//! [`decrypt`]: fn@crate::decrypt
//! [`encrypt_async`]: crate::encrypt_async
//! [`encrypt`]: fn@crate::encrypt
//! [`to_frame`]: crate::to_frame
//!
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(clippy::unwrap_used, clippy::todo, unsafe_code, unused_imports)]
#![doc = include_str!("../README.md")]
mod aad;
#[cfg(feature = "aes")]
#[cfg_attr(docsrs, doc(cfg(feature = "aes")))]
pub mod aes;
mod ciphertext;
mod context;
#[cfg(feature = "jiff")]
mod date_value;
#[cfg(feature = "rust_decimal")]
mod decimal_value;
pub mod decrypt;
pub mod encrypt;
pub mod frame;
#[cfg(feature = "hlist")]
#[cfg_attr(docsrs, doc(cfg(feature = "hlist")))]
pub mod hlist;
pub mod leaf;
#[cfg(feature = "aes")]
mod nonce;
pub mod plaintext;
pub mod seal;
// Other crates are built against `shape`, the old path of `encrypt::shape`.
#[doc(hidden)]
pub use encrypt::shape;
// Other crates are built against `tags`, the old path of `leaf::tags`.
#[doc(hidden)]
pub use leaf::tags;
#[cfg(feature = "jiff")]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
mod timestamp;
// Other crates are built against `typed`, the old path of `decrypt`.
#[doc(hidden)]
pub mod typed {
    pub use crate::decrypt::*;
}
mod unspecified;
#[cfg(feature = "uuid")]
mod uuid_value;

// The data model: sources, sinks and the scalar kinds.
#[doc(inline)]
pub use plaintext::{
    Bytes, Encrypt, EncryptRef, FixedType, Float, Int, Kind, KnownLogical, Lent, Logical, MapSink,
    ParseValueKindError, Physical, Raw, Scalar, SealedNull, SeqSink, Sink, SourceError, Tee,
    TimeUnit, UnknownLogical, UnknownLogicalId, ValueKind, Width,
};
/// Derive [`Encrypt`] for a struct or a fieldless enum. A struct walks as
/// a map keyed by field name; a fieldless enum as an int leaf holding the
/// variant's discriminant. Pair it with [`Decrypt`] to read the value back.
/// Inlined so the `#[aead(...)]` reference renders here.
#[doc(inline)]
pub use vitaminc_aead_derive::Encrypt;
// Encryption: the sink, the ciphers and the entry points.
#[doc(inline)]
pub use encrypt::shape::{Refusal, Unencryptable};
#[doc(inline)]
pub use encrypt::{encrypt, encrypt_async, plan, EncryptError, EncryptSink};
#[doc(inline)]
pub use seal::{AsyncCipher, Cipher, Node, Opened, Pending};
// Decryption: typed targets, and sinks of any kind.
#[doc(inline)]
pub use decrypt::walk::{decrypt_into, decrypt_into_async, decrypt_to_frame, walk, DecryptError};
#[doc(inline)]
pub use decrypt::{
    decrypt, decrypt_async, DecodeError, Decrypt, DecryptProtected, FromScalar, ScalarTarget,
    TakesScalar,
};
// The frame: a value as transport bytes, and back.
#[doc(inline)]
pub use frame::{to_frame, Frame, FrameWriter, OwnedFrame, PassthroughFrame};
// Wipeable scalars: a UTC instant that always encrypts, and a date, a
// decimal and a uuid, each the leaf of the type it wraps.
#[cfg(feature = "jiff")]
pub use date_value::Date;
#[cfg(feature = "rust_decimal")]
pub use decimal_value::Decimal;
#[cfg(feature = "jiff")]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
#[doc(inline)]
pub use timestamp::{OutOfRange, Timestamp};
#[cfg(feature = "uuid")]
pub use uuid_value::Uuid;

pub use aad::{Context, ContextPiece, IntoAad, IntoContext, LeafTypeAad};
#[cfg(feature = "aes")]
pub(crate) use ciphertext::CipherTextBuilder;
#[doc(inline)]
pub use ciphertext::{LocalCipherText, WIRE_VERSION};
#[doc(inline)]
pub use context::ContextTag;
#[cfg(feature = "aes")]
pub(crate) use nonce::{NonceGenerator, RandomNonceGenerator};
#[doc(inline)]
pub use seal::node::CipherText;
#[doc(inline)]
pub use unspecified::Unspecified;
