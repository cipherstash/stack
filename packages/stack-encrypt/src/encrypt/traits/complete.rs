//! The [`Complete`] trait.

use crate::encrypt::Declaration;

/// A declaration that can run: each ciphertext in it has a context.
///
/// [`encrypt`](super::EncryptDeclaration::encrypt) and
/// [`decrypt`](crate::decrypt::DecryptDeclaration::decrypt) need it. A
/// declaration implements this trait only when its type says that it is
/// complete. So a ciphertext with no context does not run, and the
/// compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, EncryptDeclaration as _};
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
/// use stack_encrypt::encrypt::{ciphertext, EncryptDeclaration as _, PathDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K: 'static>(cipher: &KeysetCipher<'_, K>) {
///     let pending = ciphertext()
///         .path(segment!("users"))
///         .encrypt("ada@example.com", cipher);
/// #   let _ = pending;
/// }
/// ```
///
/// | Declaration | Complete |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | No: it has no context |
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes: it has no context to need |
/// | [`a.path(path)`](super::PathDeclaration::path) | Yes: the path is a part of the context |
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot run: a ciphertext in it has no context",
    note = "give the declaration a part of a context, such as a path: `.path(segment!(\"users\"))`"
)]
pub trait Complete: Declaration {}
