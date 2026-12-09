//! A path: the part of a context that names the data.

use crate::{ContextPiece, IntoContext as _, NonEmpty};

/// What [`path`](crate::encrypt::PathDeclaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one type that implements it.
pub trait IntoPath: sealed::Sealed {
    /// The path, as a part of a context.
    #[doc(hidden)]
    fn into_path(self) -> ContextPiece<'static>;
}

mod sealed {
    /// Only this crate implements [`IntoPath`](super::IntoPath). So every
    /// path has passed this crate's checks.
    pub trait Sealed {}
}

/// One segment of a path: plain text that is not empty.
///
/// [`segment!`](crate::segment) makes it. That macro checks the text when
/// the program compiles.
#[derive(Clone, Copy)]
pub struct PathSegment(NonEmpty<&'static str>);

impl PathSegment {
    /// For the expansion of [`segment!`](crate::segment) only. The macro
    /// has checked that `text` is plain.
    #[doc(hidden)]
    pub const fn __checked(text: NonEmpty<&'static str>) -> Self {
        Self(text)
    }
}

impl sealed::Sealed for PathSegment {}

impl IntoPath for PathSegment {
    fn into_path(self) -> ContextPiece<'static> {
        self.0.into_context().into_owned()
    }
}

/// One segment of a path, checked when the program compiles.
///
/// The text must be a string literal. It must also be plain:
///
/// - It is not empty.
/// - It has no `/`, `(` or `)`.
/// - It has no control character and no invisible character.
/// - It does not begin with `b64:`, a digit or `-`.
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, PathDeclaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).path(segment!("email"));
/// # let _ = email;
/// ```
///
/// An empty segment does not compile:
///
/// ```compile_fail
/// let users = stack_encrypt::segment!("");
/// ```
///
/// A segment that is not plain does not compile:
///
/// ```compile_fail
/// let users = stack_encrypt::segment!("users/email");
/// ```
#[macro_export]
macro_rules! segment {
    ($($input:tt)*) => {
        $crate::__private::segment_with_crate!($crate; $($input)*)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    mod given_a_segment {
        use super::*;

        #[test]
        fn is_its_text_as_a_part_of_a_context() {
            let users = crate::segment!("users");

            assert_eq!(
                users.into_path(),
                ContextPiece::Text("users".into()),
                "the path should be the text of the segment"
            );
        }

        #[test]
        fn keeps_text_that_is_not_ascii() {
            let name = crate::segment!("café");

            assert_eq!(
                name.into_path(),
                ContextPiece::Text("café".into()),
                "the path should be the text of the segment, unchanged"
            );
        }

        #[test]
        fn gives_the_same_path_each_time() {
            let users = crate::segment!("users");

            assert_eq!(
                users.into_path(),
                users.into_path(),
                "a copy of a segment should give the same path"
            );
        }
    }
}
