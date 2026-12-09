//! A path: the part of a context that names the data.

use crate::__private::PrivateTrait;
use crate::context::OuterContext;
use crate::{ContextPiece, IntoContext as _, Label, NonEmpty};

/// What [`path`](crate::encrypt::PathDeclaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one type that implements it.
pub trait IntoPath: PrivateTrait {
    /// The path, as a part of a context. A path that is not plain text
    /// makes `outer` refuse every operation.
    #[doc(hidden)]
    fn into_path(self, outer: &mut OuterContext) -> ContextPiece<'static>;
}

/// One segment of a path: plain text that is not empty.
///
/// [`segment!`](crate::segment) makes it. That macro checks the text when
/// the program compiles.
///
/// The text is checked again each time a declaration with this segment
/// runs. So a segment that is not plain never reaches a context, however
/// the segment was made.
#[derive(Clone, Copy)]
pub struct PathSegment(NonEmpty<&'static str>);

impl PathSegment {
    /// For the expansion of [`segment!`](crate::segment) only. The macro
    /// has checked that `text` is plain.
    ///
    /// This function does not check `text`. A declaration checks it when
    /// the declaration runs, and refuses text that is not plain with
    /// [`PlanError::ContextLabel`](crate::plan::PlanError::ContextLabel),
    /// before any key is requested.
    #[doc(hidden)]
    pub const fn __checked(text: NonEmpty<&'static str>) -> Self {
        Self(text)
    }
}

impl PrivateTrait for PathSegment {}

impl IntoPath for PathSegment {
    fn into_path(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        if let Err(why) = Label::check_segment(0, self.0.into_inner()) {
            outer.refuse_path(why);
        }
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
                users.into_path(&mut OuterContext::empty()),
                ContextPiece::Text("users".into()),
                "the path should be the text of the segment"
            );
        }

        #[test]
        fn keeps_text_that_is_not_ascii() {
            let name = crate::segment!("café");

            assert_eq!(
                name.into_path(&mut OuterContext::empty()),
                ContextPiece::Text("café".into()),
                "the path should be the text of the segment, unchanged"
            );
        }

        #[test]
        fn gives_the_same_path_each_time() {
            let users = crate::segment!("users");

            assert_eq!(
                users.into_path(&mut OuterContext::empty()),
                users.into_path(&mut OuterContext::empty()),
                "a copy of a segment should give the same path"
            );
        }

        #[test]
        fn refuses_nothing() {
            let mut outer = OuterContext::empty();

            let _ = crate::segment!("users").into_path(&mut outer);

            assert!(
                outer.check().is_ok(),
                "a segment of the macro should refuse nothing"
            );
        }
    }

    mod given_a_segment_that_the_macro_did_not_make {
        use super::*;
        use crate::plan::PlanError;
        use crate::{nonempty, Error, LabelError};

        /// The refusal of a declaration with a segment of `text`.
        fn refusal(text: NonEmpty<&'static str>) -> Option<Error> {
            let mut outer = OuterContext::empty();
            let _ = PathSegment::__checked(text).into_path(&mut outer);
            outer.check().err()
        }

        #[test]
        fn refuses_text_with_the_separator() {
            let refused = refusal(nonempty!("users/email"));

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(PlanError::ContextLabel(
                        LabelError::Separator { index: 0 }
                    )))
                ),
                "expected `LabelError::Separator`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_text_that_begins_like_another_form() {
            let refused = refusal(nonempty!("b64:dXNlcnM"));

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(PlanError::ContextLabel(
                        LabelError::ReservedPrefix { index: 0 }
                    )))
                ),
                "expected `LabelError::ReservedPrefix`, got: {refused:?}"
            );
        }
    }
}
