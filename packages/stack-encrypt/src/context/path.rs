//! A path: the component of a context that names the data.

use std::borrow::Cow;

use crate::__private::PrivateTrait;
use crate::context::{Labelled, OuterContext};
use crate::{ContextPiece, Label, NonEmpty, StackCipherText};

/// What [`path`](crate::encrypt::Declaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one public type that implements
/// it.
pub trait IntoPath: PrivateTrait {
    /// `outer` with this path before everything that it has. A path that
    /// is not plain text makes `outer` refuse every operation.
    #[doc(hidden)]
    fn preceding(self, outer: OuterContext) -> OuterContext;

    /// [`preceding`](Self::preceding) at decryption. A label is read from
    /// `encrypted`. Any other path is the one of encryption.
    #[doc(hidden)]
    fn preceding_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: OuterContext,
    ) -> OuterContext
    where
        Self: Sized,
    {
        let _ = encrypted;
        self.preceding(outer)
    }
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

/// A labelled path segment is a label. The node of a path is under `path`.
impl crate::context::Label for Labelled<PathSegment> {
    const KEY: &'static str = PATH;
}

/// The key of the label of a path in the encrypted value.
pub(crate) const PATH: &str = "path";

impl IntoPath for PathSegment {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        segment_preceding(Cow::Borrowed(self.0.into_inner()), outer)
    }
}

/// `outer` with the one segment `text` before everything that it has.
///
/// This is the one place that puts a segment in a context. The text is
/// checked here, each time a declaration runs. Text that is not plain
/// makes `outer` refuse every operation.
pub(crate) fn segment_preceding(text: Cow<'static, str>, mut outer: OuterContext) -> OuterContext {
    let segment = checked_segment(text, &mut outer);
    outer.preceded_by_path(segment)
}

/// The segment `text` as it is in a context. Text that is not plain makes
/// `outer` refuse every operation.
fn checked_segment(text: Cow<'static, str>, outer: &mut OuterContext) -> ContextPiece<'static> {
    if let Err(why) = Label::check_segment(0, &text) {
        outer.refuse_path(why);
    }
    ContextPiece::Text(text)
}

/// `outer` with the one labelled segment `text` before everything that it
/// has. The segment is a path, as it is with no label. It is also the
/// next segment of the label of the path.
///
/// This is the one place that makes a segment a label.
pub(crate) fn labelled_segment_preceding(
    text: Cow<'static, str>,
    outer: OuterContext,
) -> OuterContext {
    segment_preceding(text, outer).with_its_last_path_labelled()
}

/// [`labelled_segment_preceding`] at decryption. The segment is read from
/// the label of the path in `encrypted`. It must be `text`.
pub(crate) fn labelled_segment_preceding_at_decryption(
    text: Cow<'static, str>,
    encrypted: &mut StackCipherText,
    mut outer: OuterContext,
) -> OuterContext {
    let declared = checked_segment(text, &mut outer);
    outer.preceded_by_labelled_path(declared, encrypted)
}

impl PathSegment {
    /// `outer` with this segment before everything that it has, when the
    /// segment is a label.
    pub(crate) fn preceding_as_a_label(self, outer: OuterContext) -> OuterContext {
        labelled_segment_preceding(Cow::Borrowed(self.0.into_inner()), outer)
    }

    /// [`preceding_as_a_label`](Self::preceding_as_a_label) at
    /// decryption. The segment is read from the label of the path in
    /// `encrypted`. It must be this segment.
    pub(crate) fn preceding_as_a_label_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: OuterContext,
    ) -> OuterContext {
        labelled_segment_preceding_at_decryption(
            Cow::Borrowed(self.0.into_inner()),
            encrypted,
            outer,
        )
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
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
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
    use crate::ContextPiece;

    mod given_the_text_of_a_labelled_segment {
        use super::*;

        #[test]
        fn is_the_path_that_it_is_with_no_label() {
            assert_eq!(
                labelled_segment_preceding("users".into(), OuterContext::empty()).ciphertext(),
                segment_preceding("users".into(), OuterContext::empty()).ciphertext(),
                "a label should not change the path"
            );
        }

        #[test]
        fn is_the_next_segment_of_the_label_of_the_path() {
            let outer = labelled_segment_preceding("email".into(), OuterContext::empty());
            let outer = labelled_segment_preceding("users".into(), outer);

            assert_eq!(
                outer.labels(),
                [(
                    PATH,
                    ContextPiece::List(vec![
                        ContextPiece::Text("users".into()),
                        ContextPiece::Text("email".into()),
                    ])
                )],
                "the label should have each segment, in the order of the path"
            );
        }

        #[test]
        fn refuses_text_that_is_not_plain() {
            let outer = labelled_segment_preceding("a/b".into(), OuterContext::empty());

            assert!(
                outer.check().is_err(),
                "a labelled segment that is not plain should be refused"
            );
        }

        #[test]
        fn refuses_an_encrypted_value_with_no_label_at_decryption() {
            let mut encrypted = recipher_aead::CipherText::Map(Vec::new());

            let outer = labelled_segment_preceding_at_decryption(
                "users".into(),
                &mut encrypted,
                OuterContext::empty(),
            );

            assert!(
                outer.check().is_err(),
                "a value with no label of the path should be refused"
            );
        }
    }

    mod given_a_segment {
        use super::*;

        #[test]
        fn is_its_text_as_a_component_of_a_context() {
            let users = crate::segment!("users");

            assert_eq!(
                users.preceding(OuterContext::empty()).ciphertext(),
                Some(ContextPiece::Text("users".into())),
                "the path should be the text of the segment"
            );
        }

        #[test]
        fn keeps_text_that_is_not_ascii() {
            let name = crate::segment!("café");

            assert_eq!(
                name.preceding(OuterContext::empty()).ciphertext(),
                Some(ContextPiece::Text("café".into())),
                "the path should be the text of the segment, unchanged"
            );
        }

        #[test]
        fn gives_the_same_path_each_time() {
            let users = crate::segment!("users");

            assert_eq!(
                users.preceding(OuterContext::empty()).ciphertext(),
                users.preceding(OuterContext::empty()).ciphertext(),
                "a copy of a segment should give the same path"
            );
        }

        #[test]
        fn refuses_nothing() {
            let outer = crate::segment!("users").preceding(OuterContext::empty());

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
            PathSegment::__checked(text)
                .preceding(OuterContext::empty())
                .check()
                .err()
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
