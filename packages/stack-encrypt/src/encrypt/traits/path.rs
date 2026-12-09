//! The [`PathDeclaration`] trait.

use crate::context::IntoPath;
use crate::encrypt::adapters::Path;
use crate::encrypt::Declaration;

/// A declaration that can take a path.
///
/// A path names the data, such as `users` or `email`. It is a part of the
/// context of a ciphertext and of the context of a term.
///
/// Chained paths are in the order of the calls. The first call is the
/// first part of the context:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, PathDeclaration as _};
/// use stack_encrypt::segment;
///
/// // The context is `(users, email)`.
/// let email = ciphertext().path(segment!("users")).path(segment!("email"));
/// # let _ = email;
/// ```
///
/// The paths are the first parts of a context. So a path cannot follow a
/// [partition](super::PartitionDeclaration) or a
/// [bind](super::BindDeclaration).
///
/// A declaration that keeps the value in the clear has no context, so it
/// takes no path:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{passthrough, PathDeclaration as _};
/// use stack_encrypt::segment;
///
/// let id = passthrough().path(segment!("users"));
/// ```
pub trait PathDeclaration: Declaration {
    /// This declaration with `path` as the next part of its context.
    fn path<P>(self, path: P) -> Path<Self, P>
    where
        P: IntoPath,
    {
        Path(self, path)
    }
}
