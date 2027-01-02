// These definitions precede the README so rustdoc links to the version being built.
// The README supplies published-API URLs for GitHub. See docs/documentation.md.
//! [`CodecError`]: crate::CodecError
//! [`DecodeError`]: crate::DecodeError
//! [`EncodeLeaf`]: crate::EncodeLeaf
//! [`decode_ciphertext_with`]: crate::decode_ciphertext_with
//! [`encoded_ciphertext_len`]: crate::encoded_ciphertext_len
//! [`FrameError`]: crate::FrameError
//! [`FrameWriter`]: crate::FrameWriter
//! [`Frame`]: crate::Frame
//! [`MAX_DEPTH`]: crate::MAX_DEPTH
//! [`OwnedFrame`]: crate::OwnedFrame
//! [`PassthroughFrame`]: crate::PassthroughFrame
//! [`decode_ciphertext`]: crate::decode_ciphertext
//! [`encode_ciphertext`]: crate::encode_ciphertext
//! [`NodeWriter`]: crate::NodeWriter
//! [`TransportNode::parse`]: crate::TransportNode::parse
//! [`write_nodes`]: crate::write_nodes
//! [`tags`]: crate::tags
//! [`to_frame`]: crate::to_frame
//!
// Workspace crates release together; keep cross-crate links on that version.
#![deny(missing_docs)]
#![doc = concat!(
    "\n[`CipherText`]: https://docs.rs/recipher-aead/", env!("CARGO_PKG_VERSION"),
    "/recipher_aead/enum.CipherText.html\n",
    "\n[`Encrypt`]: https://docs.rs/recipher-aead/", env!("CARGO_PKG_VERSION"),
    "/recipher_aead/trait.Encrypt.html\n",
    "\n[`Sink`]: https://docs.rs/recipher-aead/", env!("CARGO_PKG_VERSION"),
    "/recipher_aead/trait.Sink.html\n",
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(clippy::unwrap_used, clippy::todo, unsafe_code, unused_imports)]
#![doc = include_str!("../README.md")]
pub mod transport;

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
pub mod serde;

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
pub mod storage;

#[cfg(feature = "serde")]
mod write;

/// The frame: a value as transport bytes, and back. These live in
/// `recipher-aead` next to the leaf codec they share, and are re-exported
/// here so a binding that depends on this crate has the whole transport.
pub use recipher_aead::frame::{
    Elements, FrameError, FrameWriteError, OwnedFrameContainer, OwnedFrameSink, ARRAY, MAX_DEPTH,
    OBJECT, PASSTHROUGH,
};
/// The leaf tag table, which lives with the leaf codec in `recipher-aead`.
pub use recipher_aead::tags;
pub use recipher_aead::{to_frame, Frame, FrameWriter, OwnedFrame, PassthroughFrame};
pub use transport::{
    decode_ciphertext, decode_ciphertext_with, encode_ciphertext, encoded_ciphertext_len,
    write_nodes, CodecError, DecodeError, EncodeLeaf, LeafWriter, MapWriter, NodeWriter,
    SequenceWriter, TransportNode, WrittenNode,
};
