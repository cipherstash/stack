//! The [`Declaration`] trait.

use recipher_aead::plaintext::Sink;
use recipher_aead::EncryptError;

use crate::context::DeclarationContext;
use crate::encrypt::adapters::Zip;
use crate::encrypt::Outputs;
use crate::{KeysetCipher, Pending, Unspecified};

/// The error of the walk. Every sink of a declaration reports this type,
/// so that two sinks can read one walk.
pub type WalkError = EncryptError<Unspecified>;

/// How one value is encrypted.
///
/// See the [module docs](crate::encrypt) for the parts of a declaration
/// and the order they run in.
///
/// A declaration that can run also implements
/// [`Encryptable`](super::Encryptable). That trait has `encrypt`.
pub trait Declaration: Sized {
    /// What one walk leaves. Nothing in it is sealed.
    ///
    /// A plaintext in it is wiped when the value is dropped.
    type Staged: Default + 'static;

    /// The sink that a value is walked into. It writes to a
    /// [`Staged`](Self::Staged).
    type Sink<'s>: Sink<Error = WalkError>
    where
        Self: 's;

    /// The sink that stages a value in `staged`.
    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s>;

    /// Request the keys, seal what the walk staged, and return the
    /// outputs, under `contexts`.
    ///
    /// An adapter adds its own part to `contexts`, and calls the
    /// declaration inside it.
    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Outputs, K>;

    /// This declaration and `other`, from one walk of the value, under the
    /// same contexts. The outputs of `other` follow the outputs of this
    /// one.
    fn zip<B: Declaration>(self, other: B) -> Zip<Self, B> {
        Zip(self, other)
    }
}
