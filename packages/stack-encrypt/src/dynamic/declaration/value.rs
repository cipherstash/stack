//! The value of a partition or a bind, as data: [`DynamicValue`].

use serde::de::Error as _;
use serde::ser::{Error as _, SerializeSeq as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::dynamic::context::Context;
use crate::{ContextPiece, IntoNonEmpty, NonEmpty};

/// The value of a partition or a bind, as data: text, bytes, an integer,
/// or a list of those. It is never empty.
///
/// An integer keeps its width. A `u32` and a `u64` with the same number
/// are two values, and they give two contexts. JSON has no width for an
/// integer, so serde reads a JSON number as a `u64` or as an `i64`. A
/// frame keeps the width.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub struct DynamicValue(#[non_sensitive] NonEmpty<ContextPiece<'static>>);

impl DynamicValue {
    /// `piece` as a value, or `None` when it is empty.
    pub(super) fn new(piece: &ContextPiece<'static>) -> Option<Self> {
        NonEmpty::new(piece.clone()).ok().map(Self)
    }
}

impl PrivateTrait for DynamicValue {}

/// The value was checked when it was read. So a partition or a bind in
/// Rust takes it, as it takes a [`NonEmpty`] value.
impl IntoNonEmpty for DynamicValue {
    type Value = ContextPiece<'static>;

    fn into_non_empty(self) -> NonEmpty<ContextPiece<'static>> {
        self.0
    }
}

impl<'de> Deserialize<'de> for DynamicValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let Context(piece) = Context::deserialize(deserializer)?;
        NonEmpty::new(piece)
            .map(Self)
            .map_err(|_| D::Error::custom("the value of a partition or a bind is empty"))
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
struct Piece<'a>(&'a ContextPiece<'static>);

impl Serialize for Piece<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            ContextPiece::Text(text) => serializer.serialize_str(text),
            ContextPiece::Bytes(bytes) => serializer.serialize_bytes(bytes),
            ContextPiece::U8(value) => serializer.serialize_u8(*value),
            ContextPiece::U16(value) => serializer.serialize_u16(*value),
            ContextPiece::U32(value) => serializer.serialize_u32(*value),
            ContextPiece::U64(value) => serializer.serialize_u64(*value),
            ContextPiece::I8(value) => serializer.serialize_i8(*value),
            ContextPiece::I16(value) => serializer.serialize_i16(*value),
            ContextPiece::I32(value) => serializer.serialize_i32(*value),
            ContextPiece::I64(value) => serializer.serialize_i64(*value),
            ContextPiece::List(pieces) => {
                let mut list = serializer.serialize_seq(Some(pieces.len()))?;
                for piece in pieces {
                    list.serialize_element(&Piece(piece))?;
                }
                list.end()
            }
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
                (ContextPiece::U8(7), Tree::UInt8(7)),
                (ContextPiece::U16(7), Tree::UInt16(7)),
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
                (ContextPiece::I8(-7), Tree::Int8(-7)),
                (ContextPiece::I16(-7), Tree::Int16(-7)),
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
}
