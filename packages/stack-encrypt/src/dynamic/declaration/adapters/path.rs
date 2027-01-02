//! The paths of a context, as data: a list of segments.

use serde::Deserialize;
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::{
    labelled_segment_preceding, segment_preceding, IntoPath, Labelled, OuterContext, SegmentError,
    PATH,
};
use crate::error::refusal;

/// The paths of a context, as a list of segments: one segment or more,
/// each of them a segment by the rule of [`PathSegment`](crate::context::PathSegment). `segment!`
/// applies the same rule when the program compiles.
///
/// A static declaration has one segment for each call of `path`, and
/// each call changes the type of the declaration. The data has a list
/// whose length is known only when the program runs. So the list is one
/// value, and one call of `path` takes it.
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Deserialize)]
#[cfg_attr(
    feature = "test-support",
    derive(serde::Serialize),
    serde(into = "Vec<String>")
)]
#[serde(try_from = "Vec<String>")]
pub(in crate::dynamic::declaration) struct Paths(#[non_sensitive] Vec<String>);

impl TryFrom<Vec<String>> for Paths {
    type Error = PathError;

    fn try_from(segments: Vec<String>) -> Result<Self, PathError> {
        if segments.is_empty() {
            return Err(PathError::NoSegment);
        }
        segments
            .iter()
            .enumerate()
            .try_for_each(|(index, segment)| {
                SegmentError::for_text(segment)
                    .map_or(Ok(()), |why| Err(PathError::Segment { index, why }))
            })?;
        Ok(Self(segments))
    }
}

/// Why a list of segments is not a path.
///
/// A dynamic declaration has its path as a list of segments.
/// The list has one segment or more, and each segment follows the rule of
/// [`PathSegment`](crate::context::PathSegment). This error says which of the two the list breaks:
///
/// - When the data is read, serde refuses a list that breaks them, and
///   gives this message.
/// - When a test writes a static declaration as a dynamic declaration,
///   `NotDynamic::Path` has this error. That needs the `test-support`
///   feature.
///
/// The message names the rule and the place of the segment, never its
/// text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PathError {
    /// The list has no segment.
    #[error("a path needs at least one segment")]
    NoSegment,
    /// A segment breaks the rule of a segment.
    #[error("segment {index} of the path is refused: {why}")]
    Segment {
        /// The place of the segment in the list, counting from zero.
        index: usize,
        /// The rule that the segment breaks.
        #[source]
        why: SegmentError,
    },
}

#[cfg(feature = "test-support")]
impl From<Paths> for Vec<String> {
    fn from(paths: Paths) -> Self {
        paths.0
    }
}

impl Paths {
    /// These segments as the path that a typed output stores.
    ///
    /// # Errors
    ///
    /// [`refusal::Error::Internal`] when a segment breaks the rule of a
    /// segment. `Paths` checks each segment with the same rule when it is
    /// made, so this refusal is a fault of this crate.
    pub(super) fn to_output_path(&self) -> Result<crate::output::Path, refusal::Error> {
        crate::output::Path::from_texts(self.0.clone()).map_err(|_| refusal::Error::Internal)
    }
}

impl PrivateTrait for Paths {}

/// Each segment is one path, in the order of the list. So the list gives
/// the context of one call of `path` for each segment.
///
/// Each segment is added by the function that adds a
/// [`segment!`](crate::segment). So a segment of the data is in the
/// context as a segment of a static declaration is.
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
/// The path of a static declaration is a label when each of its segments
/// is one. The list is one value, so the list as a whole is labelled.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::outputs::StoredLabels;
    use crate::segment;
    use crate::tests::{pair, text, with_paths};

    fn paths<const N: usize>(segments: [&str; N]) -> Paths {
        Paths::try_from(segments.map(str::to_owned).to_vec()).expect("each text is a segment")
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

            assert_eq!(
                refused,
                Some(PathError::NoSegment),
                "a list with no segment should be refused"
            );
        }
    }

    mod given_text_that_breaks_the_rule_of_a_segment {
        use super::*;

        /// Why the data refuses the path `users`, then `text`.
        fn refusal(text: &str) -> Option<PathError> {
            Paths::try_from(vec!["users".to_owned(), text.to_owned()]).err()
        }

        #[test]
        fn refuses_an_empty_segment() {
            assert_eq!(
                refusal(""),
                Some(PathError::Segment {
                    index: 1,
                    why: SegmentError::Empty
                }),
                "the second segment should be refused as empty"
            );
        }

        #[test]
        fn refuses_a_control_character() {
            for text in ["a\0b", "a\tb", "a\nb", "\0"] {
                assert_eq!(
                    refusal(text),
                    Some(PathError::Segment {
                        index: 1,
                        why: SegmentError::ControlCharacter
                    }),
                    "{text:?} should be refused for its control character"
                );
            }
        }

        #[test]
        fn refuses_whitespace_at_the_start_or_the_end() {
            for text in [" name", "name ", " ", "\u{3000}name", "name\u{a0}"] {
                assert_eq!(
                    refusal(text),
                    Some(PathError::Segment {
                        index: 1,
                        why: SegmentError::LeadingOrTrailingWhitespace
                    }),
                    "{text:?} should be refused for its whitespace"
                );
            }
        }

        #[test]
        fn names_the_segment_and_the_rule_in_the_message() {
            let refused = refusal("name ").expect("a trailing space should be refused");

            assert_eq!(
                refused.to_string(),
                "segment 1 of the path is refused: a path segment begins or ends with whitespace",
                "the message should name the segment by its place and name the rule"
            );
        }

        #[test]
        fn is_refused_when_the_data_is_read() {
            let refused = serde_json::from_value::<Paths>(serde_json::json!(["users", "a\tb"]))
                .err()
                .map(|error| error.to_string());

            assert_eq!(
                refused.as_deref(),
                Some(
                    "segment 1 of the path is refused: a path segment has a control character, \
                     such as a NUL byte, a tab, or a newline"
                ),
                "serde should refuse the data with the message of the rule"
            );
        }
    }

    mod given_text_that_follows_the_rule_of_a_segment {
        use super::*;

        #[test]
        fn takes_a_space_inside_a_segment() {
            assert_eq!(
                Vec::from(paths(["users", "first name"])),
                ["users", "first name"],
                "a space inside a segment should be taken"
            );
        }

        #[test]
        fn takes_a_segment_that_begins_with_a_digit() {
            assert_eq!(
                Vec::from(paths(["users", "2fa_secret"])),
                ["users", "2fa_secret"],
                "`2fa_secret` is a quoted PostgreSQL name, and should be taken"
            );
        }
    }

    /// The rule is `SegmentError::for_text` of `recipher-aead`. `segment!`
    /// calls the same function when the program compiles. The fixture
    /// checks that a dynamic declaration reads each segment by that rule.
    mod given_the_shared_fixture {
        use super::*;

        /// The segments of a path of the one segment `text`, as the data
        /// form reads them.
        fn paths_of(text: &str) -> Result<Vec<String>, PathError> {
            Paths::try_from(vec![text.to_owned()]).map(Vec::from)
        }

        fn list(key: &str) -> Vec<String> {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../../../tests/fixtures/path_segments.json"
            ))
            .expect("the fixture should be JSON");
            let list: Vec<String> = fixture[key]
                .as_array()
                .unwrap_or_else(|| panic!("the fixture should have the list {key:?}"))
                .iter()
                .map(|text| text.as_str().expect("each entry should be text").to_owned())
                .collect();
            assert!(!list.is_empty(), "the list {key:?} should not be empty");
            list
        }

        #[test]
        fn takes_each_segment() {
            for text in list("segments") {
                assert_eq!(
                    paths_of(&text),
                    Ok(vec![text.clone()]),
                    "{text:?} should be a segment"
                );
            }
        }

        #[test]
        fn refuses_each_text_that_is_not_a_segment() {
            for text in list("not_segments") {
                assert!(
                    matches!(paths_of(&text), Err(PathError::Segment { index: 0, .. })),
                    "{text:?} should not be a segment"
                );
            }
        }
    }

    mod given_a_segment_that_the_descriptor_escapes {
        use super::*;

        #[test]
        fn is_read_and_written_back() {
            let segments = ["users", "2fa_secret", "a/b", "users (old)", "b64:dXNlcnM"];

            assert_eq!(
                Vec::from(paths(segments)),
                segments,
                "each segment should be written as it was read"
            );
        }

        #[test]
        fn is_the_context_of_the_segment_in_rust() {
            let in_rust = segment!("2fa_secret").preceding(OuterContext::empty());
            let in_rust = segment!("a/b").preceding(in_rust);

            assert_eq!(
                paths(["a/b", "2fa_secret"])
                    .preceding(OuterContext::empty())
                    .ciphertext(),
                in_rust.ciphertext(),
                "the data should give the context of the segments of the static declaration"
            );
        }
    }

    mod given_a_labelled_list_of_segments {
        use super::*;
        use crate::context::label;
        use crate::error::refusal::Reason;
        use crate::{ContextPiece, Error};

        /// An encrypted value with the label of the path `segments`.
        fn with_the_label<const N: usize>(segments: [&'static str; N]) -> StoredLabels {
            let label = crate::context::frame_of(&ContextPiece::List(
                segments.iter().map(|segment| text(segment)).collect(),
            ))
            .expect("a list of text has a frame");
            StoredLabels::from(vec![(
                "path".to_owned(),
                recipher_aead::CipherText::Label(label),
            )])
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
            let labels = with_the_label(["users", "email"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding(OuterContext::empty().at_decryption())
                .with_labels_read(labels);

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
            let labels = with_the_label(["users", "name"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding(OuterContext::empty().at_decryption())
                .with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_label_with_more_segments_than_the_data() {
            let labels = with_the_label(["app", "users", "email"]);

            let outer = Labelled(paths(["users", "email"]))
                .preceding(OuterContext::empty().at_decryption())
                .with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_encrypted_value_with_no_label() {
            let outer = Labelled(paths(["users"]))
                .preceding(OuterContext::empty().at_decryption())
                .with_labels_read(StoredLabels::from(Vec::new()));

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
