//! The [`EncryptFold`] trait.

use recipher_aead::plaintext::Sink;
use recipher_aead::EncryptError;

use crate::context::DeclarationContext;
use crate::encrypt::Declaration;
use crate::{KeysetCipher, Pending, StackCipherText, Unspecified};

/// The error of the walk. Every sink of a declaration reports this type,
/// so that two sinks can read one walk.
pub type WalkError = EncryptError<Unspecified>;

/// The steps of encryption: a sink, and a fold.
///
/// Every operation and every adapter implements this trait. An adapter
/// calls the steps of the declaration inside it.
///
/// A declaration that has the steps cannot always encrypt. A ciphertext
/// has them, and it needs a context first. A declaration that can encrypt
/// implements [`EncryptDeclaration`](super::EncryptDeclaration) too.
pub trait EncryptFold: Declaration {
    /// The plaintext that one walk leaves, in the form that the
    /// declaration needs. Nothing in it is sealed.
    ///
    /// A plaintext in it is wiped when the value is dropped.
    type StagedPlaintext: Default + 'static;

    /// The sink that a value is walked into. It writes to a
    /// [`StagedPlaintext`](Self::StagedPlaintext).
    type Sink<'s>: Sink<Error = WalkError>
    where
        Self: 's;

    /// The sink that stages a value in `staged`.
    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s>;

    /// Fold this declaration into the pending encryption of what the walk
    /// staged, under `contexts`.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that seals the staged value when
    /// the keys arrive.
    ///
    /// | Declaration | What its `fold_encrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own part to `contexts`, and calls `fold_encrypt` of the declaration inside it |
    /// | An operation | Reads its context from `contexts`, and makes one key request for each leaf of the staged value |
    ///
    /// A refusal that `fold_encrypt` finds is in the `Pending`. Awaiting
    /// that `Pending` gives the refusal, and sends nothing.
    ///
    /// Only an adapter calls this method, and [`encrypt`](super::EncryptDeclaration::encrypt)
    /// starts the fold with no part in `contexts`. Only this crate makes a
    /// [`DeclarationContext`] or adds a part to one.
    ///
    /// The fold of the [`path`](super::PathDeclaration::path) adapter:
    ///
    /// ```text
    /// fn fold_encrypt(self, staged, cipher, contexts) -> Pending<StackCipherText, K> {
    ///     // Add this adapter's path to the contexts.
    ///     let (inside, contexts) = self.inside(contexts);
    ///     // Fold the declaration inside, under those contexts.
    ///     inside.fold_encrypt(staged, cipher, contexts)
    /// }
    /// ```
    fn fold_encrypt<'a, K: 'static>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, StackCipherText, K>;
}
