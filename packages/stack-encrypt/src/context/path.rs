//! A path: the component of a context that names the data.

use std::borrow::Cow;

use crate::__private::PrivateTrait;
use crate::context::{Given, Label, Labelled, OuterContext};
use crate::{ContextPiece, IntoContext, NonEmpty};

/// What [`path`](crate::encrypt::Declaration::path) takes.
///
/// | Value | Example |
/// |---|---|
/// | A segment, checked when the program compiles | `segment!("users")` |
/// | A segment that is a label | `label(segment!("users"))` |
/// | A segment that the caller gives at each call. It is always a label | `label(given::<PathSegment>())` |
///
/// A segment that the caller gives is checked when the call runs, by the
/// rule that [`segment!`](crate::segment) checks when the program
/// compiles. See [`given`](crate::context::given()).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a path segment",
    note = "a path segment is `segment!(\"users\")`, or a label of one: `label(segment!(\"users\"))`",
    note = "a path segment that the caller gives is a label: `label(given::<PathSegment>())`"
)]
pub trait IntoPath: PrivateTrait {
    /// The given path segments of a declaration, when the declaration
    /// inside it has `Inner`. It is `Inner`. When the caller gives this
    /// segment, a [`PathSegment`] is before it.
    #[doc(hidden)]
    type Given<Inner>;

    /// `outer` with this path before everything that it has.
    #[doc(hidden)]
    fn preceding(self, outer: OuterContext) -> OuterContext;
}

/// One segment of a path: text that is not empty, with no control
/// character, and with no whitespace at its start or end.
///
/// [`segment!`](crate::segment) makes it. That macro checks the text when
/// the program compiles. The segment is in the context as its text.
#[derive(Clone, Copy)]
pub struct PathSegment(NonEmpty<&'static str>);

impl PathSegment {
    /// For the expansion of [`segment!`](crate::segment) only. The macro
    /// has checked that `text` is a string literal that follows the rule
    /// of a segment.
    #[doc(hidden)]
    pub const fn __checked(text: NonEmpty<&'static str>) -> Self {
        Self(text)
    }

    /// Whether `text` is a path segment, as the rule that it breaks when it
    /// is not one.
    ///
    /// A segment that the caller gives is checked with this rule. The
    /// data form of a declaration reads its segments with it too.
    /// `segment!` applies a copy of it when the program compiles, because
    /// a proc-macro crate cannot depend on this crate. Both read
    /// `tests/fixtures/path_segments.json` in their tests, so the two
    /// cannot drift apart.
    pub(crate) fn check(text: &str) -> Result<(), SegmentError> {
        if text.is_empty() {
            Err(SegmentError::Empty)
        } else if text.chars().any(char::is_control) {
            Err(SegmentError::ControlCharacter)
        } else if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
            Err(SegmentError::LeadingOrTrailingWhitespace)
        } else {
            Ok(())
        }
    }
}

/// Why text is not a path segment.
///
/// A segment names data, such as a table or a column. It often ends up as
/// the name of a PostgreSQL table or column, or of a DynamoDB attribute.
/// So a segment is refused when it could not be such a name, or when it
/// looks like another segment:
///
/// - a NUL byte is never part of a PostgreSQL name;
/// - `"email "` and `"email"` look the same, but are two different
///   contexts. A value encrypted under one does not decrypt under the
///   other.
///
/// A space inside a segment is allowed: `first name` is a segment.
///
/// The message names the rule that the text breaks. It does not quote
/// the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    /// The segment is empty.
    #[error("a path segment is empty")]
    Empty,
    /// The segment has a control character, such as a NUL byte, a tab,
    /// or a newline.
    #[error("a path segment has a control character, such as a NUL byte, a tab, or a newline")]
    ControlCharacter,
    /// The segment begins or ends with whitespace, such as a space.
    #[error("a path segment begins or ends with whitespace")]
    LeadingOrTrailingWhitespace,
}

impl SegmentError {
    /// The `snake_case` name of the rule that the segment breaks, as the
    /// payload of an error reports it.
    pub(crate) fn rule_name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::ControlCharacter => "control_character",
            Self::LeadingOrTrailingWhitespace => "leading_or_trailing_whitespace",
        }
    }
}

impl PrivateTrait for PathSegment {}

/// A segment is in a context as its text. So
/// [`given::<PathSegment>()`](crate::context::given()) names a segment
/// that the caller gives.
impl<'a> IntoContext<'a> for PathSegment {
    fn into_context(self) -> ContextPiece<'a> {
        ContextPiece::Text(Cow::Borrowed(self.0.into_inner()))
    }
}

/// A labelled path segment is a label. The node of a path is under `path`.
impl Label for Labelled<PathSegment> {
    const KEY: &'static str = PATH;
}

/// The key of the label of a path in the encrypted value.
pub(crate) const PATH: &str = "path";

/// A labelled segment that the caller gives is a label too. Its node is
/// the node of the path, under `path`.
impl Label for Labelled<Given<PathSegment>> {
    const KEY: &'static str = PATH;
}

/// A segment that the caller gives at each call, as a label. The value
/// is the next segment that the caller gives. At decryption, the label
/// gives it.
impl IntoPath for Labelled<Given<PathSegment>> {
    type Given<Inner> = (PathSegment, Inner);

    fn preceding(self, outer: OuterContext) -> OuterContext {
        outer.preceded_by_a_given_path()
    }
}

impl IntoPath for PathSegment {
    type Given<Inner> = Inner;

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
/// The segment is a string literal. The text of a segment:
///
/// - is not empty;
/// - has no control character, such as a NUL byte, a tab, or a newline;
/// - does not begin or end with whitespace.
///
/// Any other text is a segment. A space inside it is allowed. So
/// `first name`, `2fa_secret`, `a/b`, and `users (old)` are each one
/// segment.
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).path(segment!("email"));
/// let secret = ciphertext().path(segment!("users")).path(segment!("2fa_secret"));
/// let name = ciphertext().path(segment!("users")).path(segment!("first name"));
/// # let _ = (email, secret, name);
/// ```
///
/// A segment often ends up as the name of a table or a column. PostgreSQL
/// refuses a NUL byte in a name. And `"email "` looks like `"email"`, but
/// the two are different contexts: a value encrypted under one does not
/// decrypt under the other. So the macro refuses both.
///
/// The data form of a declaration takes the same segments. It refuses the
/// same text when the data is read. The data form is
/// `dynamic::DynamicDeclaration`, with the `dynamic` feature.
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
/// A segment with a control character does not compile:
///
/// ```compile_fail
/// let users = stack_encrypt::segment!("users\0");
/// ```
///
/// A segment that begins or ends with whitespace does not compile:
///
/// ```compile_fail
/// let email = stack_encrypt::segment!("email ");
/// ```
///
/// A value that is not a string literal does not compile:
///
/// ```compile_fail
/// let name = "users";
/// let users = stack_encrypt::segment!(name);
/// ```
///
/// The macro takes only a string literal, because it checks the text when
/// the program compiles. A segment names data, such as a table or a
/// column. The text of a segment is part of the schema, not a value that
/// the program reads when it runs. To use one segment in many places,
/// keep it in a constant:
///
/// ```
/// use stack_encrypt::context::PathSegment;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// const USERS: PathSegment = segment!("users");
///
/// let email = ciphertext().path(USERS).path(segment!("email"));
/// let name = ciphertext().path(USERS).path(segment!("name"));
/// # let _ = (email, name);
/// ```
///
/// A name that the program reads when it runs goes in one of two places.
/// The first is a segment that the caller gives at the call:
/// `label(given::<PathSegment>())` in the declaration, and the text in
/// [`with_path`](crate::encrypt::EncryptCall::with_path). The call checks
/// that text by the rule of this macro. See
/// [A path that the caller gives](crate::encrypt#a-path-that-the-caller-gives).
///
/// The second is the data form, `dynamic::DynamicDeclaration`, with the
/// `dynamic` feature. The data form checks each segment when it reads the
/// data.
#[macro_export]
macro_rules! segment {
    ($($input:tt)*) => {
        $crate::__private::segment_with_crate!($crate; $($input)*)
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::outputs::StoredLabels;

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
            let outer =
                labelled_segment_preceding("users".into(), OuterContext::empty().at_decryption())
                    .with_labels_read(StoredLabels::from(Vec::new()));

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
