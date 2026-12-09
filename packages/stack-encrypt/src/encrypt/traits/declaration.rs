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
/// This trait has what both directions share. Each direction has two
/// traits of its own:
///
/// | Direction | The steps | The call |
/// |---|---|---|
/// | Encryption | [`EncryptFold`](super::EncryptFold): each operation and adapter | [`EncryptionDeclaration`](super::EncryptionDeclaration): a declaration that can encrypt |
/// | Decryption | [`DecryptFold`](crate::decrypt::DecryptFold): each operation and adapter with an output to open | [`DecryptionDeclaration`](crate::decrypt::DecryptionDeclaration): a declaration that can decrypt |
///
/// Only this crate implements this trait, and the traits that need it. So
/// every declaration is made of the operations and the adapters here.
/// Code outside this crate cannot say that a type can encrypt or decrypt:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::Declaration;
///
/// struct Mine;
///
/// impl Declaration for Mine {}
/// ```
pub trait Declaration: Sized + sealed::Sealed {
    /// The types of the partitions that the caller gives at each call: a
    /// list with the partition that was declared last first. `()` when the
    /// caller gives none.
    ///
    /// [`with_partition`](crate::encrypt::EncryptCall::with_partition) takes the
    /// values for this list.
    type GivenPartitions;

    /// The types of the binds that the caller gives at each call, as
    /// [`GivenPartitions`](Self::GivenPartitions) is for the partitions.
    type GivenBinds;

    /// This declaration and `other`, from one walk of the value, under the
    /// same outer context.
    ///
    /// | Direction | What the two sides give |
    /// |---|---|
    /// | Encryption | The outputs of this declaration, then the outputs of `other` |
    /// | Decryption | What this declaration opens. `other` is not opened |
    ///
    /// So the declaration that decrypts goes first. A `Zip` whose first
    /// side has no decrypt step has none, and the compiler says so:
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptFold;
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// fn has_the_decrypt_step(_: &impl DecryptFold) {}
    ///
    /// has_the_decrypt_step(&ciphertext().zip(passthrough()));
    /// ```
    ///
    /// ```compile_fail
    /// use stack_encrypt::decrypt::DecryptFold;
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// fn has_the_decrypt_step(_: &impl DecryptFold) {}
    ///
    /// has_the_decrypt_step(&passthrough().zip(ciphertext()));
    /// ```
    ///
    /// Both sides are under the same outer context. So both take the same
    /// values from the caller, and `other` must declare the same given
    /// parts as this declaration.
    fn zip<B>(self, other: B) -> Zip<Self, B>
    where
        B: Declaration<GivenPartitions = Self::GivenPartitions, GivenBinds = Self::GivenBinds>,
    {
        Zip(self, other)
    }
}
