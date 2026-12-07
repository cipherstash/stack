//! What is stored: a [`Ciphertext`], a [`StackCipherText`] tree, and the
//! sealed leaf they are made of, a [`SealedValue`].

pub(crate) mod leaf_layout;
mod leaves;
pub mod transcode;
mod tree;

pub use leaves::{Ciphertext, LeafBytesError, SealedValue};
pub use tree::StackCipherText;
