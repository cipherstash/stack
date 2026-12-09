//! The [`Declaration`] trait.

use crate::encrypt::adapters::Zip;

pub(crate) mod sealed {
    /// Only this crate implements [`Declaration`](super::Declaration).
    pub trait Sealed {}
}

/// How one value is encrypted, and how it is decrypted.
///
/// See the [module docs](crate::encrypt) for the parts of a declaration
/// and the order they run in.
///
/// This trait has what both directions share. Each direction has a trait
/// of its own:
///
/// | Trait | The call | The step that each adapter and operation implements |
/// |---|---|---|
/// | [`EncryptDeclaration`](super::EncryptDeclaration) | `encrypt` | `fold_encrypt` |
/// | [`DecryptDeclaration`](crate::decrypt::DecryptDeclaration) | `decrypt` | `fold_decrypt` |
///
/// A declaration can run a call when it is [`Complete`](super::Complete).
///
/// Only this crate implements this trait, and the traits that need it. So
/// every declaration is made of the operations and the adapters here.
/// Code outside this crate cannot make a declaration [`Complete`]:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::Declaration;
///
/// struct Mine;
///
/// impl Declaration for Mine {}
/// ```
///
/// [`Complete`]: super::Complete
pub trait Declaration: Sized + sealed::Sealed {
    /// This declaration and `other`, from one walk of the value, under the
    /// same contexts.
    ///
    /// | Direction | What the two sides give |
    /// |---|---|
    /// | Encryption | The outputs of this declaration, then the outputs of `other` |
    /// | Decryption | What this declaration opens. `other` is not opened |
    ///
    /// So the declaration that decrypts goes first. A `Zip` whose first
    /// side does not decrypt does not decrypt, and the compiler says so:
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptDeclaration;
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// fn decrypts(_: &impl DecryptDeclaration) {}
    ///
    /// decrypts(&ciphertext().zip(passthrough()));
    /// ```
    ///
    /// ```compile_fail
    /// use stack_encrypt::decrypt::DecryptDeclaration;
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// fn decrypts(_: &impl DecryptDeclaration) {}
    ///
    /// decrypts(&passthrough().zip(ciphertext()));
    /// ```
    fn zip<B: Declaration>(self, other: B) -> Zip<Self, B> {
        Zip(self, other)
    }
}
