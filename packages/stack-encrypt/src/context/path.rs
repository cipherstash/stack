//! A path: the component of a context that names the data.

use std::borrow::Cow;

use crate::__private::PrivateTrait;
use crate::context::{Labelled, OuterContext};
use crate::{ContextPiece, NonEmpty};

/// What [`path`](crate::encrypt::Declaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one public type that implements
/// it.
pub trait IntoPath: PrivateTrait {
    /// `outer` with this path before everything that it has.
    #[doc(hidden)]
    fn preceding(self, outer: OuterContext) -> OuterContext;
}

/// One segment of a path: text that is not empty.
///
/// [`segment!`](crate::segment) makes it. That macro checks the text when
/// the program compiles. The segment is in the context as its text.
#[derive(Clone, Copy)]
pub struct PathSegment(NonEmpty<&'static str>);

impl PathSegment {
    /// For the expansion of [`segment!`](crate::segment) only. The macro
    /// has checked that `text` is a string literal.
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
/// This is the one place that puts a segment in a context. The segment is
/// in the context as its text.
pub(crate) fn segment_preceding(text: Cow<'static, str>, outer: OuterContext) -> OuterContext {
    outer.preceded_by_path(ContextPiece::Text(text))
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

impl PathSegment {
    /// `outer` with this segment before everything that it has, when the
    /// segment is a label.
    pub(crate) fn preceding_as_a_label(self, outer: OuterContext) -> OuterContext {
        labelled_segment_preceding(Cow::Borrowed(self.0.into_inner()), outer)
    }
}

/// One segment of a path, checked when the program compiles.
///
/// The segment is a string literal that is not empty. Any other text is a
/// segment: `2fa_secret`, `a/b`, and `users (old)` are each one segment.
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).path(segment!("email"));
/// let secret = ciphertext().path(segment!("users")).path(segment!("2fa_secret"));
/// # let _ = (email, secret);
/// ```
///
/// # The key descriptor
///
/// ZeroKMS logs each key request with the key
/// [descriptor](crate::Descriptor) of its context. The descriptor prints a
/// segment such as `email` as it is. The descriptor prints other text as
/// `b64:` and the base64 of the text, so that no segment reads as another
/// one. So the path `users`, then `2fa_secret`, has the descriptor
/// `users/b64:MmZhX3NlY3JldA==`.
///
/// # What does not compile
///
/// An empty segment does not compile:
///
/// ```compile_fail
/// let users = stack_encrypt::segment!("");
/// ```
///
/// A value that is not a string literal does not compile:
///
/// ```compile_fail
/// let name = "users";
/// let users = stack_encrypt::segment!(name);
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
        fn is_one_segment_of_the_label_when_it_has_the_separator() {
            let outer = labelled_segment_preceding("a/b".into(), OuterContext::empty());

            assert!(outer.check().is_ok(), "the segment should not be refused");
            assert_eq!(
                outer.labels(),
                [(
                    PATH,
                    ContextPiece::List(vec![ContextPiece::Text("a/b".into())])
                )],
                "the label should have the one segment `a/b`"
            );
        }

        #[test]
        fn refuses_an_encrypted_value_with_no_label_at_decryption() {
            let mut encrypted = recipher_aead::CipherText::Map(Vec::new());

            let outer =
                labelled_segment_preceding("users".into(), OuterContext::empty().at_decryption())
                    .with_labels_read(&mut encrypted);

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

    mod given_a_segment_that_the_descriptor_escapes {
        use super::*;

        #[test]
        fn is_its_text_as_a_component_of_a_context() {
            for (segment, text) in [
                (crate::segment!("2fa_secret"), "2fa_secret"),
                (crate::segment!("users/email"), "users/email"),
                (crate::segment!("users (old)"), "users (old)"),
                (crate::segment!("b64:dXNlcnM"), "b64:dXNlcnM"),
            ] {
                let outer = segment.preceding(OuterContext::empty());

                assert!(outer.check().is_ok(), "{text:?} should not be refused");
                assert_eq!(
                    outer.ciphertext(),
                    Some(ContextPiece::Text(text.into())),
                    "the path should be the text {text:?}, unchanged"
                );
            }
        }
    }
}
