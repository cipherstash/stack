//! What is stored: a [`Ciphertext`], a [`StackCipherText`] tree, and the
//! sealed leaf they are made of, a [`SealedValue`].

pub(crate) mod ciphertext;
pub(crate) mod leaf_layout;
mod leaves;
pub mod transcode;
mod tree;

pub use ciphertext::{Ciphertext, OpaqueDecode, OpaqueEncode};
pub use leaves::{LeafBytesError, SealedValue};
pub use tree::StackCipherText;
