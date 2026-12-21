//! The [`DecryptFold`] trait.

use recipher_aead::{Node, Plaintext};

use crate::cipher::CipherRef;
use crate::context::{AtMostFour, OuterContext};
use crate::encrypt::Declaration;
use crate::{Pending, StackCipherText};

/// The step of decryption: a fold.
///
/// Each operation implements this trait once it is complete, when the
/// declarations inside it do. An adapter implements it when the
/// declaration inside the adapter does. An adapter calls the step of the
/// declaration inside it.
///
/// A declaration that has the step cannot always decrypt. A ciphertext
/// has it, and it needs a context first. A declaration that can decrypt
/// implements [`DecryptionDeclaration`](super::DecryptionDeclaration) too.
///
/// | Declaration | Has the step |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | Yes: it opens the sealed value, under `c` |
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes: it reads the value in the clear, under `passthrough` |
/// | `a` with a path, a partition or a bind | When `a` has it |
/// | [`a.index(i)`](crate::encrypt::Declaration::index) | When `a` has it. The term is not read |
/// | An index alone, such as [`equality()`](crate::encrypt::equality()) or [`ore()`](crate::encrypt::ore()) | No: a term opens nothing |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | When `a` has it. `a` opens each element |
/// | A [record](crate::encrypt::record()) with a field | When each field has it. Each field opens as its declaration says |
pub trait DecryptFold: Declaration {
    /// The types of the partitions that a decrypt call takes from the
    /// caller: one for each [`given`](crate::context::given()) partition
    /// that is not a [label](crate::context::label()). The encrypted
    /// value has the value of a label.
    ///
    /// It is a list of the types. The component that was declared last is
    /// first, and the list ends with `()`.
    type DecryptPartitions: AtMostFour;

    /// The types of the binds that a decrypt call takes from the caller,
    /// in the same form.
    type DecryptBinds: AtMostFour;

    /// Fold this declaration into the pending decryption of `encrypted`,
    /// under `outer`.
    ///
    /// `outer` is the accumulator of the fold. It has the components of the
    /// context that the adapters outside this declaration have added. The
    /// declaration is the only source of those components.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that opens the output when the
    /// keys arrive.
    ///
    /// `encrypted` is taken by value. Each declaration splits it and hands
    /// each part to the declaration inside it, so nothing is copied. An
    /// output that no declaration opens is dropped.
    ///
    /// | Declaration | What its `fold_decrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own component to `outer`, and calls `fold_decrypt` of the declaration inside it |
    /// | A `ciphertext()` | Splits `encrypted` into its sealed value and the copies of its labels. Reads its context from `outer` and its labels from those copies, and makes the key request for the one sealed scalar |
    /// | A `passthrough()` | Reads the value in the clear from `encrypted`. Does not read `outer`, and makes no key request |
    /// | A record | Splits `encrypted` into the outputs of each field, by the name of the field. For each field, calls `fold_decrypt` of the declaration of the field with its outputs, under the context of the record |
    /// | A sequence | Splits `encrypted` into its elements. For each element, calls `fold_decrypt` of the declaration given to `each(..)`, with `outer` unchanged |
    ///
    /// A refusal that `fold_decrypt` finds is in the `Pending`. An
    /// `encrypted` that does not have the output is one. Awaiting that
    /// `Pending` gives the refusal, and sends nothing.
    ///
    /// The `Pending` resolves to the plaintext. Nothing has read the
    /// plaintext. Each plaintext is wiped when the tree is dropped.
    ///
    /// Only an adapter calls this method, and [`decrypt`](super::DecryptionDeclaration::decrypt)
    /// starts the fold with no component in `outer`. Only this crate makes an
    /// [`OuterContext`] or adds a component to one.
    ///
    /// The fold of the [`path`](crate::encrypt::Declaration::path)
    /// adapter:
    ///
    /// ```text
    /// fn fold_decrypt(self, encrypted, cipher, outer) -> Pending<Node<Plaintext>, K> {
    ///     // Add this adapter's path to the outer context.
    ///     let (inside, outer) = self.inside(outer);
    ///     // Fold the declaration inside, under that outer context.
    ///     inside.fold_decrypt(encrypted, cipher, outer)
    /// }
    /// ```
    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a;
}
