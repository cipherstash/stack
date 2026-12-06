//! The ciphertext tree: [`StackCipherText`].

use vitaminc_aead::Node;

use super::SealedValue;

/// The recursive ciphertext container produced by [`StackCipher`](crate::StackCipher): vitaminc's
/// ciphertext tree ([`Node`]) over [`SealedValue`] leaves. Its shape
/// mirrors the encrypted plaintext: a scalar, `None` included, yields
/// `Single`, a `Vec` yields `Sequence` (or `EmptySequence`), a `HashMap` or
/// struct yields `Map` (or `EmptyMap`). Map keys are stored in the clear but
/// bound into their value's AAD. A passthrough subtree travels in the clear
/// as a [`PassthroughFrame`](vitaminc_aead::PassthroughFrame): the subtree's
/// frame bytes.
pub type StackCipherText = Node<SealedValue>;
