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
    /// Only a walk makes one: it is what the [`Sink`](Self::Sink) returns.
    /// So the type has no value for a declaration that the walk has not
    /// reached, and no `Default`.
    ///
    /// A plaintext in it is wiped when the value is dropped.
    type StagedPlaintext: 'static;

    /// The sink that a value is walked into. When the walk ends, the sink
    /// returns what it staged.
    ///
    /// | Declaration | Its sink |
    /// |---|---|
    /// | A `ciphertext()`, an index | Returns the plaintext of the one scalar or null |
    /// | A `passthrough()` | Returns the frame of the value |
    /// | A `passthrough().of::<T>()` | Returns the value, as a `T` |
    /// | `a.index(i)` | Gives the walk to the sinks of `a` and of `i`, and returns the pair of what they return |
    /// | A query | Returns what the sink of its index returns |
    /// | A record | Returns what the sink of each field returns, once the walk has given every field |
    /// | A sequence | Returns what the sink of each element returns, in the order of the elements |
    /// | An adapter | Is the sink of the declaration inside it |
    ///
    /// A record and a sequence keep a place for each child. A source drops
    /// what the sink of a child returns, so the child writes into its
    /// place, with [`IntoSlot`](recipher_aead::plaintext::IntoSlot).
    type Sink<'s>: Sink<Ok = Self::StagedPlaintext, Error = WalkError>
    where
        Self: 's;

    /// The sink of this declaration.
    fn sink(&self) -> Self::Sink<'_>;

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
}
