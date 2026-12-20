//! The value of a partition or a bind, as data: [`DynamicValue`].

use recipher_aead::frame::MAX_DEPTH;
use serde::de::Error as _;
use serde::ser::{Error as _, SerializeSeq as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::dynamic::context::Context;
use crate::{ContextPiece, IntoContext, IntoNonEmpty, NonEmpty};

/// The value of a partition or a bind, as data: text, bytes, an integer
/// of 32 or 64 bits, or a list of those. It is never empty.
///
/// An integer keeps its width. A `u32` and a `u64` with the same number
/// are two values, and they give two contexts. A frame keeps the width.
/// JSON has no width for an integer, so serde reads a JSON number as a
/// `u64`, or as an `i64` when it is negative. JSON has no bytes either.
///
/// So a value is written only in a form that reads back as the same
/// value:
///
/// | The value | In a frame | In JSON |
/// |---|---|---|
/// | Text | Yes | Yes |
/// | A `u64` | Yes | Yes |
/// | A negative `i64` | Yes | Yes |
/// | An `i64` that is not negative, an `i32`, a `u32`, or bytes | Yes | No. JSON would read it back as another value |
/// | An integer of 8, 16 or 128 bits | No | No. The reader does not take these widths |
/// | A list | When each value in it is written | When each value in it is written |
///
/// A value has at most [`MAX_DEPTH`] lists, one inside another. A label
/// writes the frame of its value beside the ciphertext. A frame has room
/// for no more lists. So a deeper value is refused when it is read.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub struct DynamicValue(#[non_sensitive] NonEmpty<ContextPiece<'static>>);

impl DynamicValue {
    /// `piece` as a value, or `None` when it is empty or has more lists
    /// than a frame has room for.
    pub(super) fn new(piece: &ContextPiece<'static>) -> Option<Self> {
        NonEmpty::new(piece.clone())
            .ok()
            .filter(|piece| in_a_frame(piece.get()))
            .map(Self)
    }
}

/// Whether the frame of a label has room for `piece`: at most [`MAX_DEPTH`]
/// lists, one inside another.
fn in_a_frame(piece: &ContextPiece<'_>) -> bool {
    lists(piece) <= MAX_DEPTH
}

/// How many lists `piece` has, one inside another: none for a value that
/// is not a list.
fn lists(piece: &ContextPiece<'_>) -> usize {
    match piece {
        ContextPiece::List(pieces) => 1 + pieces.iter().map(lists).max().unwrap_or(0),
        _ => 0,
    }
}

/// Whether `piece` has a form as data that reads back as `piece`: text,
/// bytes, an integer of 32 or 64 bits, or a list of those. A frame keeps
/// each of these. The reader takes no other kind.
pub(super) fn has_a_form(piece: &ContextPiece<'_>) -> bool {
    match piece {
        ContextPiece::Text(_)
        | ContextPiece::Bytes(_)
        | ContextPiece::U32(_)
        | ContextPiece::U64(_)
        | ContextPiece::I32(_)
        | ContextPiece::I64(_) => true,
        ContextPiece::List(pieces) => pieces.iter().all(has_a_form),
        _ => false,
    }
}

impl PrivateTrait for DynamicValue {}

/// A value read from data has a form beside the ciphertext. The reader
/// takes text, bytes, an integer, or a list of those, and each of them has
/// a form there. So a labelled partition or bind in Rust takes it.
impl crate::context::LabelValue for DynamicValue {}

/// The value was checked when it was read. So a partition or a bind in
/// Rust takes it, as it takes a [`NonEmpty`] value.
impl IntoNonEmpty for DynamicValue {
    type Value = ContextPiece<'static>;

    fn into_non_empty(self) -> NonEmpty<ContextPiece<'static>> {
        self.0
    }
}

/// A value has the context of its piece, as a [`NonEmpty`] value has the
/// context of the value in it. So the caller can give a value read from
/// data at each call, as it gives a `NonEmpty` value.
impl IntoContext<'static> for DynamicValue {
    fn into_context(self) -> ContextPiece<'static> {
        self.0.into_context()
    }
}

impl<'de> Deserialize<'de> for DynamicValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let Context(piece) = Context::deserialize(deserializer)?;
        NonEmpty::new(piece)
            .map_err(|_| D::Error::custom("the value of a partition or a bind is empty"))
            .and_then(|piece| {
                in_a_frame(piece.get())
                    .then_some(Self(piece))
                    .ok_or_else(|| {
                        D::Error::custom(format_args!(
                            "the value of a partition or a bind nests too deep: \
                         a frame has room for at most {MAX_DEPTH} lists, one inside another"
                        ))
                    })
            })
    }
}

impl Serialize for DynamicValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Piece(self.0.get()).serialize(serializer)
    }
}

/// One piece of a context, as serde writes it.
///
/// A piece is written only in a form that reads back as the same piece.
/// A format that is human readable, such as JSON, is taken to have no
/// width for an integer, and no bytes. Any other format, such as a frame,
/// is taken to keep both.
struct Piece<'a>(&'a ContextPiece<'static>);

impl Serialize for Piece<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let keeps_widths = !serializer.is_human_readable();
        match self.0 {
            ContextPiece::Text(text) => serializer.serialize_str(text),
            ContextPiece::U64(value) => serializer.serialize_u64(*value),
            ContextPiece::I64(value) if keeps_widths || *value < 0 => {
                serializer.serialize_i64(*value)
            }
            ContextPiece::Bytes(bytes) if keeps_widths => serializer.serialize_bytes(bytes),
            ContextPiece::U32(value) if keeps_widths => serializer.serialize_u32(*value),
            ContextPiece::I32(value) if keeps_widths => serializer.serialize_i32(*value),
            ContextPiece::List(pieces) => {
                let mut list = serializer.serialize_seq(Some(pieces.len()))?;
                for piece in pieces {
                    list.serialize_element(&Piece(piece))?;
                }
                list.end()
            }
            piece if has_a_form(piece) => Err(S::Error::custom(
                "this value of a partition or a bind has no form in JSON: \
                 it would be read back as another value. Write it to a frame",
            )),
            _ => Err(S::Error::custom(
                "this value of a partition or a bind has no form as data",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(data: serde_json::Value) -> Result<DynamicValue, String> {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    mod given_a_value_as_data {
        use super::*;

        #[test]
        fn reads_text() {
            assert_eq!(
                read(json!("acme")).ok(),
                DynamicValue::new(&ContextPiece::Text("acme".into())),
                "text should be read as text"
            );
        }

        #[test]
        fn reads_a_json_number_as_a_u64() {
            assert_eq!(
                read(json!(42)).ok(),
                DynamicValue::new(&ContextPiece::U64(42)),
                "JSON has no width, so a number should be a `u64`"
            );
        }

        #[test]
        fn reads_a_list() {
            let list =
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U64(7)]);

            assert_eq!(
                read(json!(["eu", 7])).ok(),
                DynamicValue::new(&list),
                "a list should be read as a list of its values"
            );
        }

        #[test]
        fn refuses_empty_text() {
            let refused = read(json!(""));

            assert!(
                refused.is_err(),
                "an empty value should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_value_in_rust {
        use super::*;

        #[test]
        fn is_empty_for_no_piece() {
            assert_eq!(
                DynamicValue::new(&ContextPiece::Text("".into())),
                None,
                "empty text should not be a value"
            );
        }

        #[test]
        fn is_written_as_it_is_read() {
            let value = DynamicValue::new(&ContextPiece::List(vec![
                ContextPiece::Text("eu".into()),
                ContextPiece::U64(7),
            ]))
            .expect("the list is not empty");

            assert_eq!(
                serde_json::to_value(&value).ok(),
                Some(json!(["eu", 7])),
                "a list should be written as a list of its values"
            );
        }

        #[test]
        fn gives_the_piece_that_it_was_made_from() {
            let piece = ContextPiece::U32(42);
            let value = DynamicValue::new(&piece).expect("an integer is not empty");

            assert_eq!(
                value.into_non_empty().into_inner(),
                piece,
                "the value should keep the width of the integer"
            );
        }
    }

    mod given_a_value_that_is_written_to_a_frame {
        use vitaminc_protected::Controlled as _;

        use super::*;
        use crate::dynamic::test_frame::Tree;

        /// The tree of the frame that `piece` is written to.
        fn written(piece: ContextPiece<'static>) -> Tree {
            let value = DynamicValue::new(&piece).expect("the piece is not empty");
            let frame = recipher_frame::serde::to_vec(&value).expect("the value has a frame");
            Tree::from_frame(frame.risky_ref()).expect("the frame is read back")
        }

        #[test]
        fn writes_text_as_text() {
            assert_eq!(
                written(ContextPiece::Text("acme".into())),
                Tree::String("acme".into()),
                "text should be written as text"
            );
        }

        #[test]
        fn writes_bytes_as_bytes() {
            assert_eq!(
                written(ContextPiece::Bytes(vec![1, 2, 3].into())),
                Tree::Bytes(vec![1, 2, 3]),
                "bytes should be written as bytes, and not as a list of integers"
            );
        }

        #[test]
        fn writes_an_unsigned_integer_at_its_width() {
            let cases = [
                (ContextPiece::U32(7), Tree::UInt32(7)),
                (ContextPiece::U64(7), Tree::UInt64(7)),
            ];

            for (piece, expected) in cases {
                assert_eq!(
                    written(piece),
                    expected,
                    "an unsigned integer should keep its width in a frame"
                );
            }
        }

        #[test]
        fn writes_a_signed_integer_at_its_width() {
            let cases = [
                (ContextPiece::I32(-7), Tree::Int32(-7)),
                (ContextPiece::I64(-7), Tree::Int64(-7)),
            ];

            for (piece, expected) in cases {
                assert_eq!(
                    written(piece),
                    expected,
                    "a signed integer should keep its width in a frame"
                );
            }
        }

        #[test]
        fn writes_a_list_as_an_array_of_its_values() {
            let list =
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U32(7)]);

            assert_eq!(
                written(list),
                Tree::Array(vec![Tree::String("eu".into()), Tree::UInt32(7)]),
                "each value of a list should be written as it is alone"
            );
        }
    }

    mod given_a_value_that_is_read_back {
        use vitaminc_protected::Controlled as _;

        use super::*;

        /// `piece` as a value.
        fn value(piece: ContextPiece<'static>) -> DynamicValue {
            DynamicValue::new(&piece).expect("the piece is not empty")
        }

        /// Each value that has a form as data, of each kind and width.
        fn every_kind() -> Vec<ContextPiece<'static>> {
            vec![
                ContextPiece::Text("acme".into()),
                ContextPiece::Bytes(vec![1, 2, 3].into()),
                ContextPiece::U32(7),
                ContextPiece::U32(u32::MAX),
                ContextPiece::U64(7),
                ContextPiece::U64(u64::MAX),
                ContextPiece::I32(7),
                ContextPiece::I32(-7),
                ContextPiece::I64(7),
                ContextPiece::I64(i64::MIN),
                ContextPiece::List(vec![
                    ContextPiece::Text("eu".into()),
                    ContextPiece::U32(7),
                    ContextPiece::Bytes(vec![9].into()),
                ]),
            ]
        }

        #[test]
        fn is_the_same_value_from_a_frame_for_each_kind_and_width() {
            for piece in every_kind() {
                let written = value(piece.clone());
                let frame = recipher_frame::serde::to_vec(&written).expect("the value has a frame");
                let read: Result<DynamicValue, _> =
                    recipher_frame::serde::from_slice(frame.risky_ref());

                assert_eq!(
                    read.ok(),
                    Some(written),
                    "{piece:?} should be read back from a frame as itself"
                );
            }
        }

        #[test]
        fn is_the_same_value_from_json_for_text_a_u64_and_a_negative_i64() {
            let pieces = [
                ContextPiece::Text("acme".into()),
                ContextPiece::U64(7),
                ContextPiece::U64(u64::MAX),
                ContextPiece::I64(-7),
                ContextPiece::I64(i64::MIN),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U64(7)]),
            ];

            for piece in pieces {
                let written = value(piece.clone());
                let json = serde_json::to_string(&written).expect("the value has JSON");
                let read: Result<DynamicValue, _> = serde_json::from_str(&json);

                assert_eq!(
                    read.ok(),
                    Some(written),
                    "{piece:?} should be read back from JSON as itself"
                );
            }
        }

        #[test]
        fn is_not_written_as_json_when_json_would_read_another_value() {
            let pieces = [
                ContextPiece::U32(7),
                ContextPiece::I32(-7),
                ContextPiece::I32(7),
                ContextPiece::I64(7),
                ContextPiece::I64(0),
                ContextPiece::Bytes(vec![1, 2, 3].into()),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U32(7)]),
            ];

            for piece in pieces {
                let refused = serde_json::to_string(&value(piece.clone())).err();

                assert!(
                    refused.is_some_and(|refused| refused.to_string().contains("no form in JSON")),
                    "{piece:?} should not be written as JSON"
                );
            }
        }

        #[test]
        fn is_not_written_for_an_integer_of_8_or_16_bits() {
            let pieces = [
                ContextPiece::U8(7),
                ContextPiece::U16(7),
                ContextPiece::I8(-7),
                ContextPiece::I16(-7),
            ];

            for piece in pieces {
                let value = value(piece.clone());
                let as_json = serde_json::to_string(&value).err().map(|e| e.to_string());
                let as_a_frame = recipher_frame::serde::to_vec(&value).is_err();

                assert_eq!(
                    as_json.as_deref(),
                    Some("this value of a partition or a bind has no form as data"),
                    "{piece:?} should not be written as JSON"
                );
                assert!(as_a_frame, "{piece:?} should not be written to a frame");
            }
        }

        #[test]
        fn has_a_form_for_each_kind_that_the_reader_takes() {
            for piece in every_kind() {
                assert!(has_a_form(&piece), "{piece:?} should have a form as data");
            }
            for piece in [
                ContextPiece::U8(7),
                ContextPiece::U16(7),
                ContextPiece::U128(7),
                ContextPiece::I8(-7),
                ContextPiece::I16(-7),
                ContextPiece::I128(-7),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U8(7)]),
            ] {
                assert!(!has_a_form(&piece), "{piece:?} should have no form as data");
            }
        }
    }

    mod given_an_integer_of_128_bits {
        use super::*;

        /// The error of writing `piece` as data.
        fn refusal(piece: ContextPiece<'static>) -> Option<String> {
            let value = DynamicValue::new(&piece).expect("an integer is not empty");
            serde_json::to_value(&value)
                .err()
                .map(|refused| refused.to_string())
        }

        #[test]
        fn has_no_form_as_data_when_it_is_unsigned() {
            assert_eq!(
                refusal(ContextPiece::U128(7)).as_deref(),
                Some("this value of a partition or a bind has no form as data"),
                "a `u128` should not be written as data"
            );
        }

        #[test]
        fn has_no_form_as_data_when_it_is_signed() {
            assert_eq!(
                refusal(ContextPiece::I128(-7)).as_deref(),
                Some("this value of a partition or a bind has no form as data"),
                "an `i128` should not be written as data"
            );
        }

        #[test]
        fn has_no_form_as_data_in_a_list() {
            let list =
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U128(7)]);

            assert_eq!(
                refusal(list).as_deref(),
                Some("this value of a partition or a bind has no form as data"),
                "a list with a `u128` in it should not be written as data"
            );
        }
    }

    mod given_a_value_that_nests_lists {
        use super::*;
        use crate::context::frame_of;

        /// `7u64` in `lists` lists, each the one value of the list around
        /// it: as JSON, and as a piece.
        fn nested(lists: usize) -> (serde_json::Value, ContextPiece<'static>) {
            (0..lists).fold((json!(7), ContextPiece::U64(7)), |(data, piece), _| {
                (json!([data]), ContextPiece::List(vec![piece]))
            })
        }

        #[test]
        fn is_read_when_the_frame_of_a_label_holds_it() {
            let (data, piece) = nested(MAX_DEPTH);

            assert!(
                frame_of(&piece).is_ok(),
                "a label should have a frame for {MAX_DEPTH} lists"
            );
            assert_eq!(
                read(data).ok(),
                DynamicValue::new(&piece),
                "a value of {MAX_DEPTH} lists should be read"
            );
        }

        #[test]
        fn is_refused_when_it_is_read_and_the_frame_of_a_label_cannot_hold_it() {
            let (data, piece) = nested(MAX_DEPTH + 1);
            let refused = read(data).err();

            assert!(
                frame_of(&piece).is_err(),
                "a label should have no frame for {} lists",
                MAX_DEPTH + 1
            );
            assert!(
                refused
                    .as_deref()
                    .is_some_and(|refused| refused.contains("nests too deep")),
                "a value that a label cannot write should be refused when it is read, got: {refused:?}"
            );
        }

        #[test]
        fn is_not_made_when_the_frame_of_a_label_cannot_hold_it() {
            let (_, piece) = nested(MAX_DEPTH + 1);

            assert_eq!(
                DynamicValue::new(&piece),
                None,
                "a value that a label cannot write should not be made"
            );
        }
    }

    /// A label of a pair or an `Option` worked before the trait
    /// `LabelValue`. A value read from data gives the same context. So it
    /// takes the place of the old label, and the stored values open.
    mod given_the_parts_of_a_pair_or_an_option {
        use vitaminc_protected::Controlled as _;

        use super::*;

        #[test]
        fn has_the_context_of_the_pair_when_json_has_two_values() {
            assert_eq!(
                read(json!(["eu", 7])).map(IntoContext::into_context).ok(),
                Some(("eu", 7u64).into_context()),
                "a list of two values should have the context of the pair"
            );
        }

        #[test]
        fn has_the_context_of_some_when_json_has_one_value() {
            assert_eq!(
                read(json!(["eu"])).map(IntoContext::into_context).ok(),
                Some(Some("eu").into_context()),
                "a list of one value should have the context of `Some`"
            );
        }

        #[test]
        fn has_the_context_of_the_pair_from_a_frame_for_a_width_that_json_does_not_keep() {
            let frame = recipher_frame::serde::to_vec(&("eu", 7i32)).expect("a pair has a frame");
            let read: Result<DynamicValue, _> =
                recipher_frame::serde::from_slice(frame.risky_ref());

            assert_eq!(
                read.map(IntoContext::into_context).ok(),
                Some(("eu", 7i32).into_context()),
                "a pair read from a frame should keep the width of its integer"
            );
        }
    }
}
