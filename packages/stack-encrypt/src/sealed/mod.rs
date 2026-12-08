//! What is stored: a [`Ciphertext`], a [`StackCipherText`] tree, and the
//! sealed leaf they are made of, a [`SealedValue`].

pub mod canonical_bytes;
pub(crate) mod ciphertext;
mod tree;
mod value;

pub mod transcode {
    //! Consuming readers over native encryption output.
    //!
    //! A destination that stores encrypted output in its own shape (an EQL
    //! envelope, say) implements [`Transcode`] with a [`Visitor`]; the cipher's
    //! native output is a [`Reader`] that drives it. Reading moves the existing
    //! leaves, markers, and terms into the destination as they are: nothing is
    //! serialised, re-encrypted, or gathered into an intermediate tree first.
    //!
    //! What a reader hands over is what the cipher produced, no more: a sealed
    //! leaf or marker is authenticated ciphertext, but passthrough metadata and
    //! terms are not, and a visitor must not present them as such.

    pub use super::tree::{MapReader, Reader, SequenceReader, Transcode, Visitor};
}

pub use tree::StackCipherText;
pub use value::{Ciphertext, LeafBytesError, SealedValue};
