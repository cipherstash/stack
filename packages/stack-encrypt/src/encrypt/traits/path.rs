//! The [`PathDeclaration`] trait, and what it takes.

use crate::encrypt::adapters::Path;
use crate::encrypt::Declaration;
use crate::ContextPiece;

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
    fn path<P: IntoPath>(self, path: P) -> Path<Self, P> {
        Path(self, path)
    }
}

/// What [`path`](PathDeclaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one type that implements it.
pub trait IntoPath: sealed::Sealed {
    /// The path, as a part of a context.
    #[doc(hidden)]
    fn into_path(self) -> ContextPiece<'static>;
}

pub(crate) mod sealed {
    /// Only this crate implements [`IntoPath`](super::IntoPath). So every
    /// path has passed this crate's checks.
    pub trait Sealed {}
}
