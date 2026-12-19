//! The [`EncryptFold`] trait.

use recipher_aead::plaintext::Sink;
use recipher_aead::EncryptError;

use crate::context::OuterContext;
use crate::encrypt::Declaration;
use crate::{KeysetCipher, Pending, StackCipherText, Unspecified};

/// The error of the walk. Every sink of a declaration reports this type,
/// so that two sinks can read one walk.
pub type WalkError = EncryptError<Unspecified>;

/// The steps of encryption: a sink, and a fold.
///
/// Each operation implements this trait once it is complete:
/// [`ciphertext()`](crate::encrypt::ciphertext),
/// [`passthrough()`](crate::encrypt::passthrough), a record with a field,
/// and a sequence with [`each`](crate::encrypt::Sequence::each). An
/// adapter implements it when the declaration inside the adapter does. An
/// adapter calls the steps of the declaration inside it.
///
/// A declaration that has the steps cannot always encrypt. A ciphertext
/// has them, and it needs a context first. A declaration that can encrypt
/// implements [`EncryptionDeclaration`](super::EncryptionDeclaration) too.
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
    /// staged, under `outer`.
    ///
    /// `outer` is the accumulator of the fold. It has the components of the
    /// context that the adapters outside this declaration have added. The
    /// declaration is the only source of those components.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that seals the staged value when
    /// the keys arrive.
    ///
    /// | Declaration | What its `fold_encrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own component to `outer`, and calls `fold_encrypt` of the declaration inside it |
    /// | A `ciphertext()` | Reads its context from `outer`, and makes the key request for the one scalar that the walk staged |
    /// | A `passthrough()` | Does not read `outer`, and makes no key request. The output is the staged value in the clear |
    /// | A record | For each field, calls `fold_encrypt` of the declaration of the field, under the context of the record |
    /// | A sequence | For each element, calls `fold_encrypt` of the declaration given to `each(..)`, with `outer` unchanged |
    ///
    /// A refusal that `fold_encrypt` finds is in the `Pending`. Awaiting
    /// that `Pending` gives the refusal, and sends nothing.
    ///
    /// Only an adapter calls this method, and [`encrypt`](super::EncryptionDeclaration::encrypt)
    /// starts the fold with no component in `outer`. Only this crate makes an
    /// [`OuterContext`] or adds a component to one.
    ///
    /// The fold of the [`path`](super::Declaration::path) adapter:
    ///
    /// ```text
    /// fn fold_encrypt(self, staged, cipher, outer) -> Pending<StackCipherText, K> {
    ///     // Add this adapter's path to the outer context.
    ///     let (inside, outer) = self.inside(outer);
    ///     // Fold the declaration inside, under that outer context.
    ///     inside.fold_encrypt(staged, cipher, outer)
    /// }
    /// ```
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static;

    /// Whether the walk staged a null that is not stored.
    ///
    /// The rule of `recipher-aead` says which nulls those are
    /// ([`EncryptNull::SEALED_NULL`](crate::EncryptNull::SEALED_NULL)): the null
    /// of text, of bytes, or of a JSON document. A sealed null of those
    /// types would be shorter than a sealed value. The walk gives such a
    /// null to [`TakesNull::omitted_null`](recipher_aead::plaintext::TakesNull::omitted_null).
    ///
    /// | Declaration | `true` when |
    /// |---|---|
    /// | A `ciphertext()`, an index | The walk gave an omitted null |
    /// | An adapter | The declaration inside it says `true` |
    /// | A `passthrough()`, a record, a sequence | Never. A passthrough keeps a null in the clear. A record and a sequence are always stored |
    ///
    /// A record leaves out a field that says `true`, so the stored record
    /// has no entry for the field. [`encrypt`](super::EncryptionDeclaration::encrypt)
    /// gives `None` for it when the value is an `Option`.
    #[doc(hidden)]
    fn is_omitted(staged: &Self::StagedPlaintext) -> bool;

    /// The row that the call was reading when it refused the value, for a
    /// declaration that encrypts many rows in one call.
    ///
    /// `staged` is what the call had kept when it stopped. The rows are
    /// counted from 0.
    ///
    /// Only a [`sequence()`](crate::encrypt::sequence()) has rows. Every
    /// other declaration returns `None`.
    #[doc(hidden)]
    fn row_in_progress(_staged: &Self::StagedPlaintext) -> Option<usize> {
        None
    }
}
