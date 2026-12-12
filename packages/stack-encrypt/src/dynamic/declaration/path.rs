//! The paths of a context, as data: a list of segments.

use serde::{Deserialize, Serialize};
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::{
    labelled_segment_preceding, labelled_segment_preceding_at_decryption, segment_preceding,
    IntoPath, Labelled, OuterContext, PATH,
};
use crate::{Label, LabelError, StackCipherText};

/// The paths of a context, as a list of segments: one segment or more,
/// each of them plain.
///
/// A declaration in Rust has one segment for each call of `path`, and
/// each call changes the type of the declaration. The data has a list
/// whose length is known only when the program runs. So the list is one
/// value, and one call of `path` takes it.
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub(super) struct Paths(#[non_sensitive] Vec<String>);

impl TryFrom<Vec<String>> for Paths {
    type Error = LabelError;

    fn try_from(segments: Vec<String>) -> Result<Self, LabelError> {
        if segments.is_empty() {
            return Err(LabelError::Empty);
        }
        segments
            .iter()
            .enumerate()
            .try_for_each(|(index, segment)| Label::check_segment(index, segment))?;
        Ok(Self(segments))
    }
}

impl From<Paths> for Vec<String> {
    fn from(paths: Paths) -> Self {
        paths.0
    }
}

impl PrivateTrait for Paths {}

/// Each segment is one path, in the order of the list. So the list gives
/// the context of one call of `path` for each segment.
///
/// Each segment is added by the function that adds a
/// [`segment!`](crate::segment). So a segment of the data is checked
/// again each time the declaration runs, as a segment in Rust is.
impl IntoPath for Paths {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        // Each path goes before everything that `outer` has. So the last
        // segment is added first, and the first segment ends up first.
        self.0.into_iter().rev().fold(outer, |outer, segment| {
            segment_preceding(segment.into(), outer)
        })
    }
}

/// A labelled list of segments is a label. The node of a path is under
/// `path`.
///
/// A path in Rust is a label when each of its segments is one. The list
/// is one value, so the list as a whole is labelled.
impl crate::context::Label for Labelled<Paths> {
    const KEY: &'static str = PATH;
}

/// Each segment is one labelled path, in the order of the list. So the
/// list gives the context and the label of one call of `path` with a
/// labelled segment for each segment.
///
/// Each segment is added by the function that adds a labelled
/// [`segment!`](crate::segment).
impl IntoPath for Labelled<Paths> {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        let Paths(segments) = self.0;
        segments.into_iter().rev().fold(outer, |outer, segment| {
            labelled_segment_preceding(segment.into(), outer)
        })
    }

    fn preceding_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: OuterContext,
    ) -> OuterContext {
        let Paths(segments) = self.0;
        segments.into_iter().rev().fold(outer, |outer, segment| {
            labelled_segment_preceding_at_decryption(segment.into(), encrypted, outer)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment;
    use crate::tests::{pair, text, with_paths};

    fn paths<const N: usize>(segments: [&str; N]) -> Paths {
        Paths::try_from(segments.map(str::to_owned).to_vec()).expect("the segments are plain")
    }

    mod given_a_list_of_segments {
        use super::*;

        #[test]
        fn is_one_path_for_one_segment() {
            assert_eq!(
                paths(["users"])
                    .preceding(OuterContext::empty())
                    .ciphertext(),
                Some(text("users")),
                "a list of one segment should be that one path"
            );
        }

        #[test]
        fn is_the_context_of_one_path_call_for_each_segment() {
            let chained = segment!("c").preceding(OuterContext::empty());
            let chained = segment!("b").preceding(chained);
            let chained = segment!("a").preceding(chained);

            assert_eq!(
                paths(["a", "b", "c"])
                    .preceding(OuterContext::empty())
                    .ciphertext(),
                chained.ciphertext(),
                "the list should give the context of the chained paths"
            );
        }

        #[test]
        fn nests_three_segments_to_the_left() {
            assert_eq!(
                paths(["a", "b", "c"])
                    .preceding(OuterContext::empty())
                    .ciphertext(),
                Some(pair(pair(text("a"), text("b")), text("c"))),
                "three segments should give `((a, b), c)`"
            );
        }

        #[test]
        fn goes_before_what_the_outer_context_has() {
            assert_eq!(
                paths(["a", "b"])
                    .preceding(with_paths(["later"]))
                    .ciphertext(),
                Some(pair(pair(text("a"), text("b")), text("later"))),
                "every segment should be before what was there"
            );
        }

        #[test]
        fn is_written_as_the_list() {
            assert_eq!(
                Vec::from(paths(["users", "email"])),
                ["users", "email"],
                "the list should be written as it was read"
            );
        }
    }

    mod given_a_list_that_is_not_a_path {
        use super::*;

        #[test]
        fn refuses_an_empty_list() {
            let refused = Paths::try_from(Vec::new()).err();

            assert!(
                matches!(refused, Some(LabelError::Empty)),
                "expected `LabelError::Empty`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_segment_that_is_not_plain() {
            let refused = Paths::try_from(vec!["users".to_owned(), "a/b".to_owned()]).err();

            assert!(
                matches!(refused, Some(LabelError::Separator { index: 1 })),
                "expected `LabelError::Separator` for the second segment, got: {refused:?}"
            );
        }
    }

    mod given_a_segment_that_is_not_plain_when_the_declaration_runs {
        use super::*;
        use crate::context::PathSegment;
        use crate::nonempty;

        #[test]
        fn refuses_as_a_segment_in_rust_does() {
            // Neither value can be made outside this crate: the data is
            // checked when it is read, and `segment!` checks its text.
            let as_data = Paths(vec!["a/b".to_owned()]);
            let in_rust = PathSegment::__checked(nonempty!("a/b"));

            let by_the_data = as_data.preceding(OuterContext::empty()).check();
            let by_rust = in_rust.preceding(OuterContext::empty()).check();

            let by_the_data = by_the_data.expect_err("the data should be refused");
            let by_rust = by_rust.expect_err("the segment in Rust should be refused");
            assert_eq!(
                by_the_data.to_string(),
                by_rust.to_string(),
                "both sides should refuse a segment that is not plain with the same error"
            );
        }
    }

    mod given_a_labelled_list_of_segments {
        use super::*;
        use crate::context::label;
        use crate::encrypt::outputs;
        use crate::error::refusal::Reason;
        use crate::{ContextPiece, Error};

        /// An encrypted value with the label of the path `segments`.
        fn with_the_label<const N: usize>(segments: [&'static str; N]) -> StackCipherText {
            let label = crate::context::frame_of(&ContextPiece::List(
                segments.iter().map(|segment| text(segment)).collect(),
            ))
            .expect("a list of text has a frame");
            outputs::with_labels(
                recipher_aead::CipherText::Map(Vec::new()),
                vec![("path", label)],
            )
        }

        #[test]
        fn is_the_context_and_the_label_of_one_labelled_path_call_for_each_segment() {
            let chained = label(segment!("c")).preceding(OuterContext::empty());
            let chained = label(segment!("b")).preceding(chained);
            let chained = label(segment!("a")).preceding(chained);

            let listed = Labelled(paths(["a", "b", "c"])).preceding(OuterContext::empty());

            assert_eq!(
                listed.ciphertext(),
                chained.ciphertext(),
                "the list should give the context of the chained labelled paths"
            );
            assert_eq!(
                listed.labels(),
                chained.labels(),
                "the list should give the label of the chained labelled paths"
            );
        }

        #[test]
        fn is_the_context_of_the_list_with_no_label() {
            assert_eq!(
                Labelled(paths(["users", "email"]))
                    .preceding(OuterContext::empty())
                    .ciphertext(),
                with_paths(["users", "email"]).ciphertext(),
                "a label should not change the context of the path"
            );
        }

        #[test]
        fn reads_its_segments_from_the_label_at_decryption() {
            let mut encrypted = with_the_label(["users", "email"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding_at_decryption(&mut encrypted, OuterContext::empty());

            assert!(
                outer.check().is_ok(),
                "a label that is the path of the data should not be refused"
            );
            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[test]
        fn refuses_a_label_with_another_segment() {
            let mut encrypted = with_the_label(["users", "name"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding_at_decryption(&mut encrypted, OuterContext::empty());

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_label_with_more_segments_than_the_data() {
            let mut encrypted = with_the_label(["app", "users", "email"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding_at_decryption(&mut encrypted, OuterContext::empty());

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_encrypted_value_with_no_label() {
            let mut encrypted = recipher_aead::CipherText::Map(Vec::new());

            let outer = Labelled(paths(["users"]))
                .preceding_at_decryption(&mut encrypted, OuterContext::empty());

            let reason = match outer.check() {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            };
            assert_eq!(
                reason,
                Some(Reason::NoLabelNode),
                "a value with no label of the path should be refused"
            );
        }
    }
}
