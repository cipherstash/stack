//! Encrypted output: one sealed value, a [`SealedValue`], and a
//! [`StackCipherText`] tree of them.

pub(crate) mod ciphertext;
mod value;

pub use value::visitor::{MapReader, Reader, SequenceReader, Transcode, Visitor};
pub use value::{SealedValue, SealedValueError};

/// The recursive ciphertext container produced by [`StackCipher`](crate::StackCipher): vitaminc's
/// ciphertext tree ([`Node`](recipher_aead::Node)) over [`SealedValue`] leaves. Its shape
/// mirrors the encrypted plaintext: a scalar, `None` included, yields
/// `Single`, a `Vec` yields `Sequence` (or `EmptySequence`), a `HashMap` or
/// struct yields `Map` (or `EmptyMap`). Map keys are stored in the clear but
/// bound into their value's AAD. A passthrough subtree travels in the clear
/// as a [`PassthroughFrame`](crate::PassthroughFrame): the subtree's
/// frame bytes.
pub type StackCipherText = recipher_aead::Node<SealedValue>;
