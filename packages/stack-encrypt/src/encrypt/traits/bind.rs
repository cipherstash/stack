//! The [`BindDeclaration`] trait.

use crate::context::{AtMostFour, IntoBind};
use crate::encrypt::adapters::Bind;
use crate::encrypt::Declaration;

/// A declaration that can take a bind.
///
/// A bind is a value that ties one ciphertext to one record, such as the
/// ID of the record. It is a part of the context of a ciphertext only. A
/// term is never derived under a bind, so a search finds the value
/// whatever record has it.
///
/// A bind goes after the paths and the partitions:
///
/// ```
/// use stack_encrypt::encrypt::{
///     ciphertext, BindDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
/// };
/// use stack_encrypt::{nonempty, segment};
///
/// // The context is `((users, tenant-a), 42)`.
/// let email = ciphertext()
///     .path(segment!("users"))
///     .partition(nonempty!("tenant-a"))
///     .bind(42u64);
/// # let _ = email;
/// ```
///
/// Several binds are allowed, in the order of the calls. A bind alone is
/// enough for a ciphertext:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::KeysetCipher;
///
/// fn seal<K>(cipher: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let pending = ciphertext().bind(42u64).encrypt("ada@example.com", cipher);
/// #   let _ = pending;
/// }
/// ```
///
/// The caller gives at most four binds. A fifth
/// [`given`](crate::context::given()) bind does not compile. See
/// [`AtMostFour`].
///
/// A partition cannot follow a bind. A path cannot follow one either:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, PartitionDeclaration as _};
/// use stack_encrypt::nonempty;
///
/// let email = ciphertext().bind(42u64).partition(nonempty!("tenant-a"));
/// ```
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, PathDeclaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().bind(42u64).path(segment!("users"));
/// ```
///
/// A declaration that keeps the value in the clear has no context, so it
/// takes no bind:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{passthrough, BindDeclaration as _};
///
/// let id = passthrough().bind(42u64);
/// ```
pub trait BindDeclaration: Declaration {
    /// This declaration with `bind` as the next part of the context of its
    /// ciphertext.
    fn bind<B>(self, bind: B) -> Bind<Self, B>
    where
        B: IntoBind,
        B::Given<Self::GivenBinds>: AtMostFour,
    {
        Bind(self, bind)
    }
}
