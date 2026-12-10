//! The [`Declaration`] trait.

use crate::__private::PrivateTrait;
use crate::context::AtMostFour;
use crate::encrypt::adapters::Zip;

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
/// A declaration is `Copy` when every value in it is `Copy`. So one
/// declaration can make many calls:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PathDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K>(keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let email = ciphertext().path(segment!("users")).path(segment!("email"));
///
///     let ada = email.encrypt("ada@example.com", keyset);
///     let grace = email.encrypt("grace@example.com", keyset);
/// #   let _ = (ada, grace);
/// }
/// ```
///
/// A value with memory of its own, such as a `NonEmpty<String>`, is
/// `Clone` and not `Copy`. A declaration with one is `Clone` too. Clone it
/// for each call but the last:
///
/// ```
/// use stack_encrypt::encrypt::{
///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _,
/// };
/// use stack_encrypt::{KeysetCipher, NonEmpty};
///
/// fn seal<K>(tenant: NonEmpty<String>, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let email = ciphertext().partition(tenant);
///
///     let ada = email.clone().encrypt("ada@example.com", keyset);
///     let grace = email.encrypt("grace@example.com", keyset);
/// #   let _ = (ada, grace);
/// }
/// ```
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
pub trait Declaration: Sized + PrivateTrait {
    /// The types of the partitions that the caller gives at each call: a
    /// list with the partition that was declared last first. `()` when the
    /// caller gives none.
    ///
    /// [`with_partition`](crate::encrypt::EncryptCall::with_partition) takes the
    /// values for this list.
    ///
    /// The list has at most four types. So code that is generic over the
    /// declaration can add a partition with a value in it, and needs no
    /// bound of its own:
    ///
    /// ```
    /// use stack_encrypt::encrypt::adapters::Partition;
    /// use stack_encrypt::encrypt::PartitionDeclaration;
    ///
    /// fn in_region<D>(declaration: D) -> Partition<D, u64>
    /// where
    ///     D: PartitionDeclaration,
    /// {
    ///     declaration.partition(7u64)
    /// }
    /// ```
    ///
    /// Code that adds a [`given`](crate::context::given()) partition to
    /// any declaration says that the longer list still has at most four:
    ///
    /// ```
    /// use stack_encrypt::context::{given, AtMostFour, Given};
    /// use stack_encrypt::encrypt::adapters::Partition;
    /// use stack_encrypt::encrypt::PartitionDeclaration;
    ///
    /// fn for_a_tenant<D>(declaration: D) -> Partition<D, Given<u64>>
    /// where
    ///     D: PartitionDeclaration,
    ///     (u64, D::GivenPartitions): AtMostFour,
    /// {
    ///     declaration.partition(given::<u64>())
    /// }
    /// ```
    type GivenPartitions: AtMostFour;

    /// The types of the binds that the caller gives at each call, as
    /// [`GivenPartitions`](Self::GivenPartitions) is for the partitions.
    type GivenBinds: AtMostFour;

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
