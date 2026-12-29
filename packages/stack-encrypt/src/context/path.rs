//! A path: the component of a context that names the data.

use std::borrow::Cow;

use crate::__private::PrivateTrait;
use crate::context::{Labelled, OuterContext};
use crate::ContextPiece;

/// What [`path`](crate::encrypt::Declaration::path) takes.
///
/// [`segment!`](crate::segment) makes the one public type that implements
/// it.
pub trait IntoPath: PrivateTrait {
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
pub struct PathSegment(&'static str);

impl PathSegment {
    /// For the expansion of [`segment!`](crate::segment) only.
    ///
    /// The macro calls it in a `const` item. There, text that breaks the
    /// rule of a segment panics, and the panic is a compile error with the
    /// message of `refusal_message`. The rule is
    /// [`SegmentError::for_text`](recipher_aead::output::SegmentError::for_text),
    /// the one copy of the rule. A dynamic declaration reads its segments
    /// with the same function.
    #[doc(hidden)]
    #[track_caller]
    // A panic in a `const` item is how a `const fn` refuses its input when
    // the program compiles. The macro calls this only in a `const` item.
    #[allow(clippy::panic)]
    pub const fn __from_literal(text: &'static str) -> Self {
        match recipher_aead::output::SegmentError::for_text(text) {
            None => Self(text),
            Some(why) => panic!("{}", refusal_message(why)),
        }
    }

    /// A segment of `text` with no check, so a test can reach the
    /// refusals of text that `segment!` refuses. Only the tests of the
    /// dynamic declaration call it.
    #[cfg(all(test, feature = "dynamic"))]
    pub(crate) const fn unchecked(text: &'static str) -> Self {
        Self(text)
    }
}

/// The compile error of [`segment!`](crate::segment) for text that breaks
/// the rule of a segment for the reason `why`.
const fn refusal_message(why: recipher_aead::output::SegmentError) -> &'static str {
    match why {
        recipher_aead::output::SegmentError::Empty => {
            "a path segment cannot be empty: name the data, such as `segment!(\"users\")`"
        }
        recipher_aead::output::SegmentError::ControlCharacter => {
            "a path segment cannot have a control character, such as a NUL byte, a tab, or a \
             newline"
        }
        recipher_aead::output::SegmentError::LeadingOrTrailingWhitespace => {
            "a path segment cannot begin or end with whitespace. A space inside it is allowed, \
             such as `segment!(\"first name\")`"
        }
        _ => "the text breaks the rule of a path segment",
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
/// the text. The type is the one of `recipher_aead::output`, where the
/// rule is.
#[cfg(feature = "dynamic")]
pub use recipher_aead::output::SegmentError;

impl PrivateTrait for PathSegment {}

/// A labelled path segment is a label. The node of a path is under `path`.
impl crate::context::Label for Labelled<PathSegment> {
    const KEY: &'static str = PATH;
}

/// The key of the label of a path in the encrypted value.
pub(crate) const PATH: &str = "path";

impl IntoPath for PathSegment {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        segment_preceding(Cow::Borrowed(self.0), outer)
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
    /// The segment as the path of a typed output stores it.
    pub(crate) fn into_output_segment(self) -> recipher_aead::output::PathSegment {
        // `segment!` checked the text by the same rule, so this does not
        // panic.
        recipher_aead::output::PathSegment::from_static(self.0)
    }

    /// `outer` with this segment before everything that it has, when the
    /// segment is a label.
    pub(crate) fn preceding_as_a_label(self, outer: OuterContext) -> OuterContext {
        labelled_segment_preceding(Cow::Borrowed(self.0), outer)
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
/// A dynamic declaration takes the same segments. It refuses the same text
/// when the data is read. A dynamic declaration is a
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
/// A name that the program reads when it runs goes in a dynamic
/// declaration, a `dynamic::DynamicDeclaration`, with the `dynamic`
/// feature. The dynamic declaration checks each segment when it reads the
/// data.
#[macro_export]
macro_rules! segment {
    ($text:literal) => {{
        // A literal that is not text is refused here, by its type.
        const TEXT: &str = $text;
        const SEGMENT: $crate::context::PathSegment =
            $crate::context::PathSegment::__from_literal(TEXT);
        SEGMENT
    }};
    ($($input:tt)*) => {
        ::core::compile_error!("`segment!` takes one string literal, such as `segment!(\"users\")`")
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

    // The macro runs `__from_literal` when the program compiles. These
    // tests run it when the tests run, so each branch has a test.
    mod given_the_text_of_a_literal {
        use super::*;

        #[test]
        fn takes_text_that_keeps_the_rule() {
            assert_eq!(
                PathSegment::__from_literal("first name").0,
                "first name",
                "text that keeps the rule should be the segment"
            );
        }

        #[test]
        #[should_panic(expected = "a path segment cannot be empty")]
        fn refuses_empty_text() {
            let _ = PathSegment::__from_literal("");
        }

        #[test]
        #[should_panic(expected = "a path segment cannot have a control character")]
        fn refuses_text_with_a_control_character() {
            let _ = PathSegment::__from_literal("users\0");
        }

        #[test]
        #[should_panic(expected = "a path segment cannot begin or end with whitespace")]
        fn refuses_text_that_ends_with_whitespace() {
            let _ = PathSegment::__from_literal("users ");
        }

        #[test]
        fn names_the_rule_that_the_text_breaks() {
            assert_eq!(
                refusal_message(recipher_aead::output::SegmentError::Empty),
                "a path segment cannot be empty: name the data, such as `segment!(\"users\")`",
                "the message of empty text should say to name the data"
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
