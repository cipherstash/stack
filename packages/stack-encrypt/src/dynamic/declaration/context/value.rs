//! The value of a partition or a bind, as data: [`DynamicValue`].

use recipher_aead::frame::MAX_DEPTH;
use serde::de::{DeserializeSeed as _, Error as _};
use serde::ser::{Error as _, SerializeSeq as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::dynamic::context::{ContextReader, Widths};
use crate::{ContextPiece, IntoContext, IntoNonEmpty, NonEmpty};

/// The value of a partition or a bind, as data: text, bytes, an integer
/// of 8, 16, 32, 64, or 128 bits, or a list of those. The value is never
/// empty.
///
/// An integer keeps its width. A `u32` and a `u64` with the same number
/// are two values, and they give two contexts. A frame keeps the width.
/// JSON has no width for an integer, so serde reads a JSON number as a
/// `u64`, or as an `i64` when it is negative. JSON has no bytes either.
///
/// The `Serialize` of a value is for tests, and needs the `test-support`
/// feature. It writes a value only in a form that reads back as the same
/// value:
///
/// | The value | In a frame | In JSON |
/// |---|---|---|
/// | Text | Yes | Yes |
/// | A `u64` | Yes | Yes |
/// | A negative `i64` | Yes | Yes |
/// | An `i64` that is not negative | Yes | No. JSON would read it back as a `u64` |
/// | A `u8`, `u16`, `u32`, or `u128`, or an `i8`, `i16`, `i32`, or `i128` | Yes | No. JSON would read it back as a `u64` or an `i64` |
/// | Bytes | Yes | No. JSON has no bytes |
/// | A list | When each value in it is written | When each value in it is written |
///
/// A `u128` is never written to JSON, even when its number is at most
/// `u64::MAX`. JSON would read it back as a `u64`.
///
/// JSON has no number above `u64::MAX` or below `i64::MIN` that serde
/// reads as an integer. serde reads such a number as a float. So a value
/// with such a number is refused when the JSON is read. Write it to a
/// frame.
///
/// A value has at most [`MAX_DEPTH`] lists, one inside another. A label
/// writes the frame of its value beside the ciphertext. A frame has room
/// for no more lists. So a deeper value is refused when it is read.
///
/// A partition or a bind of a static declaration takes a type of the
/// caller's own too.
/// The context of that type can have a part with no form as data. The
/// unit context `()` in a tuple is one. A declaration with such a value
/// is refused when a test writes it, to a frame and to JSON.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub struct DynamicValue(#[non_sensitive] LabelForm);

/// The value of a label of the dynamic output, as a visitor writes it: the
/// [`Label::value`](crate::output::Label::value) of a
/// `TenantId<DynamicValue>` or a `UniqueId<DynamicValue>`.
///
/// A [`DynamicValue`] has two rules for serde, one for each place that it
/// is in:
///
/// - Inside a `DynamicDeclaration`, it is written only in a form that
///   reads back as the same value. So `7u32` is refused in JSON. JSON has
///   no width, and `7` reads back as a `u64`. A `u64` gives another
///   context.
/// - As a label given to a visitor, it is written `7`, as a
///   `TenantId<u32>` writes it. So a static declaration and a dynamic
///   declaration store the same JSON.
///
/// `LabelForm` is the second rule, the same in every format. It writes an
/// integer with its width, text as a string, bytes as bytes, and a list as
/// a sequence. A visitor reads a label back by the
/// rule of its type: see
/// [`DeserializeLabel`](crate::output::DeserializeLabel).
///
/// The type is public only because the `LabelValue` trait names it. Only
/// the dynamic output makes one.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LabelForm(NonEmpty<ContextPiece<'static>>);

impl DynamicValue {
    /// `piece` as a value, or `None` when it is empty or has more lists
    /// than a frame has room for.
    pub(in crate::dynamic) fn new(piece: &ContextPiece<'static>) -> Option<Self> {
        NonEmpty::new(piece.clone())
            .ok()
            .filter(|piece| in_a_frame(piece.get()))
            .map(|piece| Self(LabelForm(piece)))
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

impl PrivateTrait for DynamicValue {}

/// A value read from data has a form beside the ciphertext. The reader
/// takes text, bytes, an integer of each width, or a list of those, and
/// each of them has a form there. So a labelled partition or bind of a
/// static declaration takes it.
///
/// Its form is a `LabelForm`. So a visitor writes it as it writes the
/// value of the same label of a static declaration, such as a
/// `TenantId<u32>`.
impl crate::context::LabelValue for DynamicValue {
    type Form = LabelForm;

    fn form(&self) -> &LabelForm {
        &self.0
    }
}

/// The value was checked when it was read. So a partition or a bind of a
/// static declaration takes it, as it takes a [`NonEmpty`] value.
impl IntoNonEmpty for DynamicValue {
    type Value = ContextPiece<'static>;

    fn into_non_empty(self) -> NonEmpty<ContextPiece<'static>> {
        self.0 .0
    }
}

/// A value has the context of its piece, as a [`NonEmpty`] value has the
/// context of the value in it. So the caller can give a value read from
/// data at each call, as it gives a `NonEmpty` value.
impl IntoContext<'static> for DynamicValue {
    fn into_context(self) -> ContextPiece<'static> {
        self.0 .0.into_context()
    }
}

/// The value is read with every width of an integer. The context of a
/// dynamic call and the older plan read only 32 and 64 bits.
impl<'de> Deserialize<'de> for DynamicValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let piece = ContextReader(Widths::Every).deserialize(deserializer)?;
        NonEmpty::new(piece)
            .map_err(|_| D::Error::custom("the value of a partition or a bind is empty"))
            .and_then(|piece| {
                in_a_frame(piece.get())
                    .then_some(Self(LabelForm(piece)))
                    .ok_or_else(|| {
                        D::Error::custom(format_args!(
                            "the value of a partition or a bind nests too deep: \
                         a frame has room for at most {MAX_DEPTH} lists, one inside another"
                        ))
                    })
            })
    }
}

#[cfg(feature = "test-support")]
impl Serialize for DynamicValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Piece(self.0 .0.get(), Rule::Data).serialize(serializer)
    }
}

/// One piece of a context, as serde writes it, by a [`Rule`].
///
/// By `Rule::Data`, a piece is written only in a form that reads back as
/// the same piece. A format that is human readable, such as JSON, is taken
/// to have no width for an integer, and no bytes. Any other format, such
/// as a frame, is taken to keep both. By [`Rule::Label`], each piece is
/// written with its width, in every format, as the label of a static
/// declaration writes it.
///
/// Two kinds of piece have no form as data: the unit context `()` and an
/// encoded context. A value can hold one in a list, such as a tuple of
/// the caller's own type with `()` in it. Such a value is made with no
/// check, and refused here, when it is written to a frame or to JSON. So
/// the `match` below is the one list of the pieces that have a form.
struct Piece<'a>(&'a ContextPiece<'static>, Rule);

/// The rule that a [`Piece`] is written by.
#[derive(Clone, Copy)]
enum Rule {
    /// The value of a declaration: written only in a form that reads back
    /// as the same value. Only the writer of a declaration has this rule.
    #[cfg(feature = "test-support")]
    Data,
    /// The value of a label of an output: written as the value of the
    /// same label of a static declaration is, in every format.
    Label,
}

impl Serialize for LabelForm {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Piece(self.0.get(), Rule::Label).serialize(serializer)
    }
}

/// The refusal of a piece that a frame keeps, and JSON does not.
const NOT_IN_JSON: &str = "this value of a partition or a bind has no form in JSON: \
                           it would be read back as another value. Write it to a frame";

/// The refusal of a piece that neither a frame nor JSON has a form for.
const NO_FORM: &str = "this value of a partition or a bind has no form as data";

impl Serialize for Piece<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let Self(piece, rule) = *self;
        let keeps_widths = matches!(rule, Rule::Label) || !serializer.is_human_readable();
        match piece {
            ContextPiece::Text(text) => serializer.serialize_str(text),
            ContextPiece::U64(value) => serializer.serialize_u64(*value),
            ContextPiece::I64(value) if keeps_widths || *value < 0 => {
                serializer.serialize_i64(*value)
            }
            ContextPiece::List(pieces) => {
                let mut list = serializer.serialize_seq(Some(pieces.len()))?;
                for piece in pieces {
                    list.serialize_element(&Piece(piece, rule))?;
                }
                list.end()
            }
            ContextPiece::Bytes(bytes) if keeps_widths => serializer.serialize_bytes(bytes),
            ContextPiece::U8(value) if keeps_widths => serializer.serialize_u8(*value),
            ContextPiece::U16(value) if keeps_widths => serializer.serialize_u16(*value),
            ContextPiece::U32(value) if keeps_widths => serializer.serialize_u32(*value),
            ContextPiece::U128(value) if keeps_widths => serializer.serialize_u128(*value),
            ContextPiece::I8(value) if keeps_widths => serializer.serialize_i8(*value),
            ContextPiece::I16(value) if keeps_widths => serializer.serialize_i16(*value),
            ContextPiece::I32(value) if keeps_widths => serializer.serialize_i32(*value),
            ContextPiece::I128(value) if keeps_widths => serializer.serialize_i128(*value),
            ContextPiece::Bytes(_)
            | ContextPiece::U8(_)
            | ContextPiece::U16(_)
            | ContextPiece::U32(_)
            | ContextPiece::U128(_)
            | ContextPiece::I8(_)
            | ContextPiece::I16(_)
            | ContextPiece::I32(_)
            | ContextPiece::I64(_)
            | ContextPiece::I128(_) => Err(S::Error::custom(NOT_IN_JSON)),
            // Neither a frame nor JSON has a form for these two, by design.
            // The unit context has no value to write. An encoded context is
            // bytes that the encoder already wrote. Read back from data,
            // those bytes would go into a context with no check.
            ContextPiece::Unit | ContextPiece::Encoded(_) => Err(S::Error::custom(NO_FORM)),
            // `ContextPiece` is `#[non_exhaustive]`. A kind that vitaminc
            // adds later is refused until a dynamic declaration has a form
            // for it.
            _ => Err(S::Error::custom(NO_FORM)),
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

    /// The integer 7 at each width, signed and unsigned.
    fn seven_at_each_width() -> [ContextPiece<'static>; 10] {
        [
            ContextPiece::U8(7),
            ContextPiece::U16(7),
            ContextPiece::U32(7),
            ContextPiece::U64(7),
            ContextPiece::U128(7),
            ContextPiece::I8(7),
            ContextPiece::I16(7),
            ContextPiece::I32(7),
            ContextPiece::I64(7),
            ContextPiece::I128(7),
        ]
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
        fn reads_a_negative_json_number_as_an_i64() {
            assert_eq!(
                read(json!(-42)).ok(),
                DynamicValue::new(&ContextPiece::I64(-42)),
                "JSON has no width, so a negative number should be an `i64`"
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

        #[test]
        fn refuses_a_json_number_above_the_largest_u64() {
            // serde reads this number as a float.
            let refused = serde_json::from_str::<DynamicValue>("18446744073709551616");

            assert!(
                refused.is_err(),
                "a number above `u64::MAX` should be refused in JSON, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_json_number_below_the_smallest_i64() {
            // serde reads this number as a float.
            let refused = serde_json::from_str::<DynamicValue>("-9223372036854775809");

            assert!(
                refused.is_err(),
                "a number below `i64::MIN` should be refused in JSON, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_json_number_with_a_fraction() {
            let refused = read(json!(7.5));

            assert!(
                refused.is_err(),
                "a number that is not an integer should be refused, got: {refused:?}"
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

    mod given_the_value_of_a_label {
        use super::*;
        use crate::context::LabelValue as _;

        /// The JSON of the value as data, and of its form as a label.
        fn json_of(piece: ContextPiece<'static>) -> (Option<String>, Option<String>) {
            let value = DynamicValue::new(&piece).expect("the piece is not empty");
            (
                serde_json::to_string(&value).ok(),
                serde_json::to_string(value.form()).ok(),
            )
        }

        #[test]
        fn writes_each_width_to_json_as_a_label_in_rust_does() {
            for piece in seven_at_each_width() {
                assert_eq!(
                    json_of(piece.clone()).1.as_deref(),
                    Some("7"),
                    "the form of {piece:?} should be written as the number"
                );
            }
        }

        #[test]
        fn writes_bytes_to_json_as_a_label_in_rust_does() {
            let in_rust =
                serde_json::to_string(serde_bytes::Bytes::new(&[1, 2])).expect("bytes are written");

            assert_eq!(
                json_of(ContextPiece::Bytes(vec![1, 2].into())).1,
                Some(in_rust),
                "the form of bytes should be written as the bytes of a label of a static declaration"
            );
        }

        #[test]
        fn writes_as_data_only_what_reads_back() {
            assert_eq!(
                json_of(ContextPiece::U32(7)).0,
                None,
                "a u32 as data should not be written to JSON"
            );
            assert_eq!(
                json_of(ContextPiece::U64(7)).0.as_deref(),
                Some("7"),
                "a u64 as data should be written to JSON"
            );
        }

        #[test]
        fn writes_the_same_frame_as_the_value() {
            use vitaminc_protected::Controlled as _;

            for piece in seven_at_each_width() {
                let value = DynamicValue::new(&piece).expect("the piece is not empty");
                let of_form = recipher_frame::serde::to_vec(value.form()).expect("it is written");
                let of_value = recipher_frame::serde::to_vec(&value).expect("it is written");

                assert_eq!(
                    of_form.risky_ref(),
                    of_value.risky_ref(),
                    "the form of {piece:?} should have the frame of the value"
                );
            }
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
                (ContextPiece::U128(7), Tree::UInt128(7)),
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
                (ContextPiece::I128(-7), Tree::Int128(-7)),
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
            let list = ContextPiece::List(vec![
                ContextPiece::Text("eu".into()),
                ContextPiece::U32(7),
                ContextPiece::U8(7),
            ]);

            assert_eq!(
                written(list),
                Tree::Array(vec![
                    Tree::String("eu".into()),
                    Tree::UInt32(7),
                    Tree::UInt8(7),
                ]),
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

        /// `piece`, written to a frame and read back.
        fn from_a_frame(piece: ContextPiece<'static>) -> Result<DynamicValue, String> {
            let frame = recipher_frame::serde::to_vec(&value(piece))
                .map_err(|refused| refused.to_string())?;
            recipher_frame::serde::from_slice(frame.risky_ref())
                .map_err(|refused| refused.to_string())
        }

        /// Each value that has a form as data, of each kind and width,
        /// with the smallest and the largest integer of each width.
        fn every_kind() -> Vec<ContextPiece<'static>> {
            vec![
                ContextPiece::Text("acme".into()),
                ContextPiece::Bytes(vec![1, 2, 3].into()),
                ContextPiece::U8(0),
                ContextPiece::U8(u8::MAX),
                ContextPiece::U16(0),
                ContextPiece::U16(u16::MAX),
                ContextPiece::U32(0),
                ContextPiece::U32(u32::MAX),
                ContextPiece::U64(0),
                ContextPiece::U64(u64::MAX),
                ContextPiece::U128(0),
                ContextPiece::U128(u128::from(u64::MAX) + 1),
                ContextPiece::U128(u128::MAX),
                ContextPiece::I8(i8::MIN),
                ContextPiece::I8(0),
                ContextPiece::I8(i8::MAX),
                ContextPiece::I16(i16::MIN),
                ContextPiece::I16(0),
                ContextPiece::I16(i16::MAX),
                ContextPiece::I32(i32::MIN),
                ContextPiece::I32(0),
                ContextPiece::I32(i32::MAX),
                ContextPiece::I64(i64::MIN),
                ContextPiece::I64(0),
                ContextPiece::I64(i64::MAX),
                ContextPiece::I128(i128::MIN),
                ContextPiece::I128(i128::from(i64::MIN) - 1),
                ContextPiece::I128(0),
                ContextPiece::I128(i128::from(u64::MAX) + 1),
                ContextPiece::I128(i128::MAX),
                ContextPiece::List(vec![
                    ContextPiece::Text("eu".into()),
                    ContextPiece::U8(7),
                    ContextPiece::U128(7),
                    ContextPiece::I16(-7),
                    ContextPiece::Bytes(vec![9].into()),
                ]),
                ContextPiece::List(vec![
                    ContextPiece::List(vec![]),
                    ContextPiece::List(vec![ContextPiece::I8(-7)]),
                ]),
            ]
        }

        #[test]
        fn is_the_same_value_from_a_frame_for_each_kind_and_width() {
            for piece in every_kind() {
                assert_eq!(
                    from_a_frame(piece.clone()).ok(),
                    Some(value(piece.clone())),
                    "{piece:?} should be read back from a frame as itself"
                );
            }
        }

        #[test]
        fn is_the_type_that_was_written_for_each_width() {
            for piece in seven_at_each_width() {
                let read = from_a_frame(piece.clone())
                    .expect("the value should be read back from a frame")
                    .into_non_empty()
                    .into_inner();

                assert_eq!(
                    std::mem::discriminant(&read),
                    std::mem::discriminant(&piece),
                    "{piece:?} should be read back as its own type, not as {read:?}"
                );
            }
        }

        #[test]
        fn is_another_value_for_each_width_of_one_number() {
            let read: Vec<DynamicValue> = seven_at_each_width()
                .into_iter()
                .map(|piece| from_a_frame(piece).expect("the value should be read back"))
                .collect();

            for (index, one) in read.iter().enumerate() {
                for other in &read[index + 1..] {
                    assert_ne!(
                        one, other,
                        "the number 7 at two widths should be two values"
                    );
                }
            }
        }

        #[test]
        fn is_the_same_value_from_json_for_text_a_u64_and_a_negative_i64() {
            let pieces = [
                ContextPiece::Text("acme".into()),
                ContextPiece::U64(0),
                ContextPiece::U64(7),
                ContextPiece::U64(u64::MAX),
                ContextPiece::I64(-1),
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
            let mut pieces = vec![
                ContextPiece::I64(0),
                ContextPiece::I64(i64::MAX),
                ContextPiece::I32(-7),
                ContextPiece::I8(-7),
                ContextPiece::I16(-7),
                ContextPiece::I128(-7),
                ContextPiece::I128(i128::MIN),
                ContextPiece::U128(u128::MAX),
                ContextPiece::Bytes(vec![1, 2, 3].into()),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U32(7)]),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U8(7)]),
            ];
            pieces.extend(
                seven_at_each_width()
                    .into_iter()
                    .filter(|piece| *piece != ContextPiece::U64(7)),
            );

            for piece in pieces {
                let refused = serde_json::to_string(&value(piece.clone())).err();

                assert!(
                    refused.is_some_and(|refused| {
                        let refused = refused.to_string();
                        refused.contains("no form in JSON")
                            && refused.contains("Write it to a frame")
                    }),
                    "{piece:?} should not be written as JSON, and the error should name a frame"
                );
            }
        }

        #[test]
        fn is_not_written_with_a_part_that_has_no_form_as_data() {
            // The unit context and an encoded context are empty alone. In
            // a list with an integer, they are a part of a value.
            let pieces = [
                ContextPiece::List(vec![ContextPiece::U64(7), ContextPiece::Unit]),
                ContextPiece::List(vec![
                    ContextPiece::U64(7),
                    ContextPiece::Encoded(vec![1, 2].into()),
                ]),
            ];

            for piece in pieces {
                let value = value(piece.clone());
                let as_json = serde_json::to_string(&value).err().map(|e| e.to_string());
                // A frame does not print the message of the value.
                let as_a_frame = recipher_frame::serde::to_vec(&value).err();

                assert!(
                    as_json.as_deref().is_some_and(|refused| refused
                        .contains("this value of a partition or a bind has no form as data")),
                    "{piece:?} should not be written as JSON, got: {as_json:?}"
                );
                assert!(
                    as_a_frame.is_some(),
                    "{piece:?} should not be written to a frame"
                );
            }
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
