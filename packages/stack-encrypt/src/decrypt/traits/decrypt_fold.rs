//! The [`DecryptFold`] trait.

use recipher_aead::{Node, Plaintext};

use crate::cipher::CipherRef;
use crate::context::DeclarationContext;
use crate::encrypt::Declaration;
use crate::{Pending, StackCipherText};

/// The step of decryption: a fold.
///
/// Every operation and every adapter that has an output to open implements
/// this trait. An adapter calls the step of the declaration inside it.
///
/// A declaration that has the step cannot always decrypt. A ciphertext
/// has it, and it needs a context first. A declaration that can decrypt
/// implements [`DecryptDeclaration`](super::DecryptDeclaration) too.
///
/// | Declaration | Has the step |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | Yes: it opens the sealed value, under `c` |
/// | [`passthrough()`](crate::encrypt::passthrough) | No |
/// | [`a.path(path)`](crate::encrypt::PathDeclaration::path) | When `a` has it |
/// | [`a.zip(b)`](crate::encrypt::Declaration::zip) | When `a` has it. `b` is not opened |
pub trait DecryptFold: Declaration {
    /// Fold this declaration into the pending decryption of `encrypted`,
    /// under `contexts`.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that opens the output when the
    /// keys arrive.
    ///
    /// | Declaration | What its `fold_decrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own part to `contexts`, and calls `fold_decrypt` of the declaration inside it |
    /// | An operation | Takes its own output out of `encrypted`, reads its context from `contexts`, and makes one key request for each leaf of that output |
    ///
    /// A refusal that `fold_decrypt` finds is in the `Pending`. An
    /// `encrypted` that does not have the output is one. Awaiting that
    /// `Pending` gives the refusal, and sends nothing.
    ///
    /// The `Pending` resolves to the plaintext. Nothing has read the
    /// plaintext. Each plaintext is wiped when the tree is dropped.
    ///
    /// Only an adapter calls this method, and [`decrypt`](super::DecryptDeclaration::decrypt)
    /// starts the fold with no part in `contexts`. Only this crate makes a
    /// [`DeclarationContext`] or adds a part to one.
    ///
    /// The fold of the [`path`](crate::encrypt::PathDeclaration::path)
    /// adapter:
    ///
    /// ```text
    /// fn fold_decrypt(self, encrypted, cipher, contexts) -> Pending<Node<Plaintext>, K> {
    ///     // Add this adapter's path to the contexts.
    ///     let (inside, contexts) = self.inside(contexts);
    ///     // Fold the declaration inside, under those contexts.
    ///     inside.fold_decrypt(encrypted, cipher, contexts)
    /// }
    /// ```
    fn fold_decrypt<'a, K: 'a>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Node<Plaintext>, K>;
}
