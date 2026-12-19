//! The value of a label, as the frame in its node.

use std::borrow::Cow;

use recipher_aead::decrypt::{DecodeError, Never};
use recipher_aead::plaintext::{
    visit_seq, AnySink, Encrypt, EncryptNull, EncryptRef, FixedType, Int, Logical, Physical,
    SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough, TakesScalar, TakesSeq,
};
use recipher_aead::{to_frame, OwnedFrame};

use crate::error::refusal::{self, Reason};
use crate::{ContextPiece, Error, PassthroughFrame};

/// The frame of the value of a label.
///
/// | The value | In the frame |
/// |---|---|
/// | Text | Text |
/// | Bytes | Bytes |
/// | An integer | An integer of the same width |
/// | A list | A sequence of its values |
///
/// # Errors
///
/// `label_kind` when the value, or a value in a list, is none of those.
///
/// No public call reaches this refusal. A labelled partition or bind takes
/// only a value whose type has the trait
/// [`LabelValue`](crate::context::LabelValue). Each such value has a
/// frame. The compiler refuses any other type. The check stays because
/// this crate builds an outer context from a value of any kind itself, as
/// its tests do.
pub(crate) fn frame_of(value: &ContextPiece<'static>) -> Result<PassthroughFrame, Error> {
    let not_a_label = || refusal::Error::bad_context(Reason::LabelKind).into_crate();
    if !has_a_frame(value) {
        return Err(not_a_label());
    }
    let buffer = to_frame(Value(value)).map_err(|_| not_a_label())?;
    let frame = OwnedFrame::from_buffer(buffer).map_err(|_| not_a_label())?;
    Ok(PassthroughFrame(frame.frame().as_bytes().to_vec()))
}

/// Whether `value` is of a kind that [`Value`] walks.
fn has_a_frame(value: &ContextPiece<'static>) -> bool {
    match value {
        ContextPiece::List(values) => values.iter().all(has_a_frame),
        other => scalar(other).is_some(),
    }
}

/// `value` as the scalar of a frame, or `None` when it is not one.
fn scalar<'v>(value: &'v ContextPiece<'static>) -> Option<Physical<'v>> {
    Some(match value {
        ContextPiece::Text(text) => Physical::Text(text),
        ContextPiece::Bytes(bytes) => Physical::Bytes(bytes),
        ContextPiece::U8(number) => Physical::Int(Int::U8(*number)),
        ContextPiece::U16(number) => Physical::Int(Int::U16(*number)),
        ContextPiece::U32(number) => Physical::Int(Int::U32(*number)),
        ContextPiece::U64(number) => Physical::Int(Int::U64(*number)),
        ContextPiece::U128(number) => Physical::Int(Int::U128(*number)),
        ContextPiece::I8(number) => Physical::Int(Int::I8(*number)),
        ContextPiece::I16(number) => Physical::Int(Int::I16(*number)),
        ContextPiece::I32(number) => Physical::Int(Int::I32(*number)),
        ContextPiece::I64(number) => Physical::Int(Int::I64(*number)),
        ContextPiece::I128(number) => Physical::Int(Int::I128(*number)),
        _ => return None,
    })
}

/// The value of a label, as a source that a frame is written from.
struct Value<'v>(&'v ContextPiece<'static>);

impl Encrypt for Value<'_> {
    fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
    where
        S: AnySink,
    {
        match self.0 {
            ContextPiece::List(values) => {
                visit_seq(sink, Some(values.len()), values.iter().map(Value))
            }
            // `frame_of` walks a value only after `has_a_frame`. So the
            // null is for a kind that is never walked.
            other => sink.scalar(None, scalar(other).unwrap_or(Physical::Null)),
        }
    }
}

impl EncryptNull for Value<'_> {}

/// The value of a label, read from the frame in its node. It is `None`
/// when the bytes are not the frame of a value that [`frame_of`] writes.
///
/// Nothing authenticates a label node. So anyone who can write the
/// encrypted value can make this `None`.
pub(crate) fn value_in(frame: &PassthroughFrame) -> Option<ContextPiece<'static>> {
    let parsed = frame.parse().ok()?;
    let mut read = Vec::with_capacity(1);
    parsed.visit_ref(Slot(&mut read)).ok()?;
    read.pop()
}

/// The value of a label, read from the frame `bytes` as decryption reads
/// it. For the fuzz harnesses only.
///
/// `#[doc(hidden)]`: the docs build with `--all-features`, which turns on
/// `fuzz`. This keeps the shim out of the public docs.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub fn fuzz_value_in(bytes: &[u8]) -> Option<ContextPiece<'static>> {
    value_in(&PassthroughFrame(bytes.to_vec()))
}

/// The frame of the label `value`, as encryption writes it, or `None` when
/// a label cannot have that value. For the fuzz harnesses only.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub fn fuzz_frame_of(value: &ContextPiece<'static>) -> Option<Vec<u8>> {
    frame_of(value).ok().map(|frame| frame.0)
}

/// What a [`Slot`] takes: the kinds of value that [`frame_of`] writes.
const EXPECTED: &str = "text, bytes, an integer or a list of those";

/// The most values that a list reserves room for before it reads them.
/// The count in a frame is not checked against the bytes that follow.
const RESERVED: usize = 64;

/// A sink that reads one value of a label, and adds it to a list.
struct Slot<'s>(&'s mut Vec<ContextPiece<'static>>);

impl<'s> Sink for Slot<'s> {
    type Ok = ();
    type Error = DecodeError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<'s> TakesScalar for Slot<'s> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<(), DecodeError> {
        // A value of a label has no logical type. `frame_of` writes none.
        if ty.is_some() {
            return Err(DecodeError::Expected(EXPECTED));
        }
        let piece = match value {
            Physical::Text(text) => ContextPiece::Text(Cow::Owned(text.to_owned())),
            Physical::Bytes(bytes) => ContextPiece::Bytes(Cow::Owned(bytes.to_vec())),
            Physical::Int(Int::U8(number)) => ContextPiece::U8(number),
            Physical::Int(Int::U16(number)) => ContextPiece::U16(number),
            Physical::Int(Int::U32(number)) => ContextPiece::U32(number),
            Physical::Int(Int::U64(number)) => ContextPiece::U64(number),
            Physical::Int(Int::U128(number)) => ContextPiece::U128(number),
            Physical::Int(Int::I8(number)) => ContextPiece::I8(number),
            Physical::Int(Int::I16(number)) => ContextPiece::I16(number),
            Physical::Int(Int::I32(number)) => ContextPiece::I32(number),
            Physical::Int(Int::I64(number)) => ContextPiece::I64(number),
            Physical::Int(Int::I128(number)) => ContextPiece::I128(number),
            _ => return Err(DecodeError::Expected(EXPECTED)),
        };
        self.0.push(piece);
        Ok(())
    }
}

impl<'s> TakesNull for Slot<'s> {
    fn null(self) -> Result<(), DecodeError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), DecodeError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), DecodeError> {
        Err(DecodeError::Expected(EXPECTED))
    }
}

impl<'s> TakesSeq for Slot<'s> {
    type Seq = List<'s>;

    fn seq(self, len: Option<usize>) -> Result<List<'s>, DecodeError> {
        Ok(List {
            into: self.0,
            values: Vec::with_capacity(len.unwrap_or(0).min(RESERVED)),
        })
    }
}

impl<'s> TakesMap for Slot<'s> {
    type Map = Never<()>;

    fn map(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected(EXPECTED))
    }
}

impl<'s> TakesPassthrough for Slot<'s> {
    type Passthrough = Never<()>;

    fn passthrough(self) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected(EXPECTED))
    }
}

/// A sink that reads a list of values, and adds the list to `into` when
/// it ends.
struct List<'s> {
    into: &'s mut Vec<ContextPiece<'static>>,
    values: Vec<ContextPiece<'static>>,
}

impl SeqSink for List<'_> {
    type Ok = ();
    type Error = DecodeError;
    type Element<'e>
        = Slot<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Slot<'_>, DecodeError> {
        Ok(Slot(&mut self.values))
    }

    fn end(self) -> Result<(), DecodeError> {
        self.into.push(ContextPiece::List(self.values));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::Raw;

    use super::*;
    use crate::tests::text;

    /// The frame that `recipher-aead` writes for a Rust value.
    fn frame_in_rust(value: impl Encrypt) -> Vec<u8> {
        let buffer = to_frame(value).expect("the value should have a frame");
        let frame = OwnedFrame::from_buffer(buffer).expect("the frame should be whole");
        frame.frame().as_bytes().to_vec()
    }

    /// The reason of a refusal of the caller's input.
    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    mod given_a_value_of_a_label {
        use super::*;

        #[test]
        fn is_the_frame_of_the_text() {
            assert_eq!(
                frame_of(&text("acme")).ok().map(|frame| frame.0),
                Some(frame_in_rust("acme")),
                "text should have the frame of the same text in Rust"
            );
        }

        #[test]
        fn is_the_frame_of_the_bytes() {
            let bytes = ContextPiece::Bytes(vec![1u8, 2, 3].into());

            assert_eq!(
                frame_of(&bytes).ok().map(|frame| frame.0),
                Some(frame_in_rust(vec![1u8, 2, 3])),
                "bytes should have the frame of the same bytes in Rust"
            );
        }

        #[test]
        fn keeps_the_width_of_an_integer() {
            assert_eq!(
                frame_of(&ContextPiece::U128(9)).ok().map(|frame| frame.0),
                Some(frame_in_rust(9u128)),
                "a `u128` should have the frame of a `u128`"
            );
            assert_ne!(
                frame_of(&ContextPiece::U128(9)).ok().map(|frame| frame.0),
                Some(frame_in_rust(9u64)),
                "a `u128` should not have the frame of a `u64`"
            );
        }

        #[test]
        fn is_the_frame_of_each_width_of_integer() {
            let widths = [
                // A `u8` alone is not a source in Rust: a list of them is bytes.
                (
                    ContextPiece::U8(7),
                    frame_in_rust(Raw(None, Physical::Int(Int::U8(7)))),
                ),
                (ContextPiece::U16(7), frame_in_rust(7u16)),
                (ContextPiece::U32(7), frame_in_rust(7u32)),
                (ContextPiece::U64(7), frame_in_rust(7u64)),
                (ContextPiece::U128(7), frame_in_rust(7u128)),
                (ContextPiece::I8(-7), frame_in_rust(-7i8)),
                (ContextPiece::I16(-7), frame_in_rust(-7i16)),
                (ContextPiece::I32(-7), frame_in_rust(-7i32)),
                (ContextPiece::I64(-7), frame_in_rust(-7i64)),
                (ContextPiece::I128(-7), frame_in_rust(-7i128)),
            ];

            for (value, in_rust) in widths {
                assert_eq!(
                    frame_of(&value).ok().map(|frame| frame.0),
                    Some(in_rust),
                    "the integer should have the frame of its own width: {value:?}"
                );
            }
        }

        #[test]
        fn is_the_frame_of_a_list() {
            let path = ContextPiece::List(vec![text("users"), text("email")]);

            assert_eq!(
                frame_of(&path).ok().map(|frame| frame.0),
                Some(frame_in_rust(vec!["users", "email"])),
                "a list should have the frame of a sequence of its values"
            );
        }
    }

    mod given_a_value_that_has_no_frame {
        use super::*;

        #[test]
        fn refuses_a_value_of_another_kind() {
            let refused = frame_of(&ContextPiece::Unit);

            assert_eq!(
                reason(&refused),
                Some(Reason::LabelKind),
                "a value of another kind should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_list_with_a_value_of_another_kind() {
            let refused = frame_of(&ContextPiece::List(vec![text("users"), ContextPiece::Unit]));

            assert_eq!(
                reason(&refused),
                Some(Reason::LabelKind),
                "a list with a value of another kind should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_frame_that_frame_of_wrote {
        use super::*;

        #[test]
        fn reads_each_kind_of_value_back() {
            let values = [
                text("acme"),
                ContextPiece::Bytes(vec![1u8, 2, 3].into()),
                ContextPiece::U8(7),
                ContextPiece::U16(7),
                ContextPiece::U32(7),
                ContextPiece::U64(7),
                ContextPiece::U128(7),
                ContextPiece::I8(-7),
                ContextPiece::I16(-7),
                ContextPiece::I32(-7),
                ContextPiece::I64(-7),
                ContextPiece::I128(-7),
                ContextPiece::List(vec![text("users"), text("email")]),
                ContextPiece::List(vec![
                    text("eu"),
                    ContextPiece::List(vec![ContextPiece::U64(1), ContextPiece::U128(2)]),
                ]),
                ContextPiece::List(Vec::new()),
            ];

            for value in values {
                let frame = frame_of(&value).expect("the value should have a frame");

                assert_eq!(
                    value_in(&frame),
                    Some(value.clone()),
                    "the value should be read back as it was: {value:?}"
                );
            }
        }
    }

    mod given_a_frame_that_is_not_the_value_of_a_label {
        use std::collections::BTreeMap;

        use super::*;

        /// The frame of a Rust value, as a label node has it.
        fn node_of(value: impl Encrypt) -> PassthroughFrame {
            PassthroughFrame(frame_in_rust(value))
        }

        #[test]
        fn is_none_for_bytes_that_are_not_a_frame() {
            assert_eq!(
                value_in(&PassthroughFrame(vec![0xF0])),
                None,
                "bytes that are not a frame should not be a value"
            );
        }

        #[test]
        fn is_none_for_a_map() {
            let map = BTreeMap::from([("tenant_id", 42u64)]);

            assert_eq!(value_in(&node_of(map)), None, "a map should not be a value");
        }

        #[test]
        fn is_none_for_a_boolean() {
            assert_eq!(
                value_in(&node_of(true)),
                None,
                "a boolean should not be a value"
            );
        }

        #[test]
        fn is_none_for_an_absent_value() {
            assert_eq!(
                value_in(&node_of(None::<u32>)),
                None,
                "an absent value should not be a value"
            );
        }

        #[test]
        fn is_none_for_a_list_with_a_value_of_another_kind() {
            assert_eq!(
                value_in(&node_of(vec![true, false])),
                None,
                "a list of booleans should not be a value"
            );
        }
    }

    #[cfg(feature = "fuzz")]
    mod given_the_entry_points_of_the_fuzz_harnesses {
        use super::*;

        #[test]
        fn read_back_the_value_that_they_wrote() {
            let value = ContextPiece::List(vec![
                ContextPiece::Text("users".into()),
                ContextPiece::U32(7),
            ]);

            let frame = fuzz_frame_of(&value).expect("a list of text and an integer has a frame");

            assert_eq!(
                fuzz_value_in(&frame),
                Some(value),
                "the value should be read back as itself"
            );
        }

        #[test]
        fn read_no_value_from_a_frame_that_is_not_one() {
            assert_eq!(
                fuzz_value_in(&frame_in_rust(true)),
                None,
                "a boolean should not be a value"
            );
        }
    }
}
