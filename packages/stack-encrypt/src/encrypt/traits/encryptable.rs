//! The [`Encryptable`] trait.

use crate::context::DeclarationContext;
use crate::encrypt::{Declaration, Outputs};
use crate::{Encrypt, Error, KeysetCipher, Pending};

/// A declaration that can run: each ciphertext in it has a context.
///
/// A declaration implements this trait only when its type says that. So a
/// declaration with a ciphertext and no context does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, Encryptable as _};
/// use stack_encrypt::KeysetCipher;
///
/// fn seal<K: 'static>(cipher: &KeysetCipher<'_, K>) {
///     let pending = ciphertext().encrypt("ada@example.com", cipher);
/// }
/// ```
///
/// With a path, it compiles:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, Encryptable as _, PathDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K: 'static>(cipher: &KeysetCipher<'_, K>) {
///     let pending = ciphertext()
///         .path(segment!("users"))
///         .encrypt("ada@example.com", cipher);
/// #   let _ = pending;
/// }
/// ```
pub trait Encryptable: Declaration {
    /// Encrypt `value` as this declaration says.
    ///
    /// The steps, in order:
    ///
    /// 1. The value is walked once into the declaration's sink.
    /// 2. Each adapter adds its part to the contexts.
    /// 3. The finishing step requests the keys and seals what the walk
    ///    staged.
    ///
    /// Nothing is sent until the returned [`Pending`] is awaited.
    ///
    /// # Errors
    ///
    /// The returned [`Pending`] resolves to:
    ///
    /// - [`Error::Aead`] when the walk refuses the value. What the walk
    ///   staged is dropped, and that wipes it;
    /// - any error of the finishing step.
    fn encrypt<'a, K: 'static>(
        self,
        value: impl Encrypt,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> Pending<'a, Outputs, K> {
        let mut staged = Self::Staged::default();
        // The sink borrows the declaration and `staged`. The walk ends
        // here, before either one moves.
        let walked = value.visit(self.sink(&mut staged)).is_ok();
        if walked {
            self.finish(staged, cipher, DeclarationContext::empty())
        } else {
            Pending::failed(cipher, Error::Aead)
        }
    }
}
