//! Each form of `frame!`, compared with the bytes that the other writers of
//! this crate give.

use recipher_aead::plaintext::{Logical, Physical, Raw, TimeUnit, ValueKind};
use recipher_aead::{to_frame, Encrypt, OwnedFrame};
use vitaminc_protected::Controlled as _;

use crate::tags;

/// The bytes that `to_frame` writes for `value`.
fn source_bytes(value: impl Encrypt) -> Vec<u8> {
    let buffer = to_frame(value).expect("the value should have a frame");
    buffer.risky_ref().to_vec()
}

/// The bytes of `frame`.
fn bytes(frame: &OwnedFrame) -> &[u8] {
    frame.frame().as_bytes()
}

/// `count` as a frame writes it.
fn count(count: u32) -> [u8; 4] {
    count.to_le_bytes()
}

mod given_a_single_value {
    use super::*;

    #[test]
    fn writes_null_and_undefined() {
        assert_eq!(bytes(&frame!(null)), [tags::NULL], "a null is its tag");
        assert_eq!(
            bytes(&frame!(undefined)),
            [tags::UNDEFINED],
            "`undefined` is its tag"
        );
    }

    #[test]
    fn writes_a_bool_text_and_bytes() {
        assert_eq!(bytes(&frame!(true)), [tags::BOOL_TRUE], "true is its tag");
        assert_eq!(bytes(&frame!(false)), [tags::BOOL_FALSE], "false too");
        assert_eq!(bytes(&frame!("Ada")), source_bytes("Ada"), "text is text");
        assert_eq!(
            frame!(b"\x00\xff").frame().kind(),
            Some(ValueKind::Bytes),
            "a byte string should be bytes, not a list"
        );
        assert_eq!(
            bytes(&frame!(&[1u8, 2u8])),
            source_bytes(vec![1u8, 2u8]),
            "a borrowed array of `u8` should be bytes"
        );
    }

    /// Each width by its tag and its payload, so the test depends on no
    /// other writer.
    #[test]
    fn keeps_the_width_of_each_integer() {
        macro_rules! widths {
            ($($value:literal: $ty:ty => $tag:ident, $kind:ident;)*) => {
                $(
                    let value: $ty = $value;
                    let mut expected = vec![tags::$tag];
                    expected.extend_from_slice(&value.to_le_bytes());
                    let written = frame!($value);
                    assert_eq!(bytes(&written), expected, stringify!($value));
                    assert_eq!(
                        written.frame().kind(),
                        Some(ValueKind::$kind),
                        "{} should read back at its width",
                        stringify!($value)
                    );
                    assert_eq!(bytes(&frame!(value)), expected, "a variable too");
                )*
            };
        }
        widths! {
            -7i8: i8 => INT8, Int8;
            -7i16: i16 => INT16, Int16;
            -7i32: i32 => INT32, Int32;
            -7i64: i64 => INT64, Int64;
            -7i128: i128 => INT128, Int128;
            7u8: u8 => UINT8, UInt8;
            7u16: u16 => UINT16, UInt16;
            7u32: u32 => UINT32, UInt32;
            7u64: u64 => UINT64, UInt64;
            7u128: u128 => UINT128, UInt128;
        }
    }

    #[test]
    fn keeps_the_width_of_each_float() {
        assert_eq!(bytes(&frame!(1.5f32)), source_bytes(1.5f32), "an `f32`");
        assert_eq!(bytes(&frame!(-1e-5f64)), source_bytes(-1e-5f64), "an `f64`");
        assert_ne!(
            bytes(&frame!(1.5f32)),
            bytes(&frame!(1.5f64)),
            "the two widths should differ"
        );
    }

    #[test]
    fn writes_any_source_and_any_expression() {
        let name = String::from("Ada");
        assert_eq!(bytes(&frame!(&name)), source_bytes("Ada"), "a `&String`");
        assert_eq!(
            bytes(&frame!(name.len() as u64)),
            source_bytes(3u64),
            "a method call and a cast"
        );
        assert_eq!(
            bytes(&frame!(None::<u32>)),
            [tags::NULL],
            "a `None` is a null"
        );
        assert_eq!(
            bytes(&frame!(vec!["a", "b"])),
            bytes(&frame!(["a", "b"])),
            "a `Vec` is a list"
        );
    }

    /// Each number here has its type, so the frame has that type.
    #[test]
    fn writes_a_typed_number_inside_an_expression() {
        assert_eq!(bytes(&frame!(Some(36u8 as u16))), source_bytes(36u16));
        assert_eq!(bytes(&frame!(Some(-7i16))), source_bytes(-7i16));
        assert_eq!(bytes(&frame!(-(7i16))), source_bytes(-7i16));
        assert_eq!(
            bytes(&frame!({ "age": Some(36u32) })),
            bytes(&frame!({ "age": 36u32 })),
            "a `Some` is its value"
        );

        let list = frame!([1u16, 2u16]);
        for written in [
            frame!(vec![1u16, 2]),
            frame!(&[1u16, 2][..]),
            frame!([1u16, 2].to_vec()),
            frame!(Some(vec![1u16, 2])),
        ] {
            assert_eq!(
                bytes(&written),
                bytes(&list),
                "the first element gives the type"
            );
        }
    }

    /// The expansion has no closure, so `?` leaves the caller's function.
    #[test]
    fn lets_an_expression_return_early() {
        fn parse(text: &str) -> Result<OwnedFrame, std::num::ParseIntError> {
            Ok(frame!({ "id": text.parse::<u64>()? }))
        }

        assert!(parse("7").is_ok(), "a number should be written");
        assert!(parse("x").is_err(), "the error should reach the caller");
    }
}

mod given_a_list_or_a_map {
    use super::*;

    #[test]
    fn writes_an_empty_list_and_an_empty_map() {
        assert_eq!(bytes(&frame!([])), [crate::ARRAY, 0, 0, 0, 0], "a list");
        assert_eq!(bytes(&frame!({})), [crate::OBJECT, 0, 0, 0, 0], "a map");
    }

    #[test]
    fn writes_each_element_in_order() {
        let mut expected = vec![crate::ARRAY];
        expected.extend_from_slice(&count(3));
        expected.extend_from_slice(&[tags::UINT8, 1, tags::NULL, tags::INT8, 0xff]);

        assert_eq!(bytes(&frame!([1u8, null, -1i8])), expected, "three forms");
        assert_eq!(
            bytes(&frame!([1u8, null, -1i8,])),
            expected,
            "a last comma should change nothing"
        );
    }

    #[test]
    fn writes_each_entry_in_order() {
        let mut expected = vec![crate::OBJECT];
        expected.extend_from_slice(&count(2));
        expected.extend_from_slice(&count(1));
        expected.extend_from_slice(b"b");
        expected.extend_from_slice(&[tags::UINT8, 1]);
        expected.extend_from_slice(&count(1));
        expected.extend_from_slice(b"a");
        expected.push(tags::BOOL_TRUE);

        assert_eq!(bytes(&frame!({ "b": 1u8, "a": true })), expected, "a map");
        assert_eq!(
            bytes(&frame!({ "b": 1u8, "a": true, })),
            expected,
            "a last comma should change nothing"
        );
    }

    #[test]
    fn takes_a_key_from_an_expression() {
        let key = String::from("name");
        const AGE: &str = "age";

        assert_eq!(
            bytes(&frame!({ (key): "Ada", (AGE): 36u8 })),
            bytes(&frame!({ "name": "Ada", "age": 36u8 })),
            "a key in parentheses should be the text it gives"
        );
    }

    #[test]
    fn nests_every_form() {
        let inner = frame!({ "b": [1u8, { "c": null }] });

        assert_eq!(
            bytes(&frame!({ "a": &inner, "d": undefined })),
            bytes(&frame!({ "a": { "b": [1u8, { "c": null }] }, "d": undefined })),
            "a frame inside a frame should be the same as its literal"
        );
    }
}

mod given_a_logical_type_or_a_passthrough {
    use super::*;

    #[test]
    fn writes_the_bytes_of_the_rust_type() {
        let day = jiff::civil::date(2026, 11, 14);
        let days = recipher_aead::plaintext::kinds::jiff::date_days(day);
        let price = rust_decimal::Decimal::new(1_050, 2);

        assert_eq!(
            bytes(&frame!(logical(Logical::Date, days))),
            bytes(&frame!(day)),
            "a date"
        );
        assert_eq!(
            bytes(&frame!(logical(Logical::Decimal { scale: 2 }, 1_050i64))),
            bytes(&frame!(price)),
            "a decimal"
        );
    }

    #[test]
    fn writes_bytes_under_a_uuid() {
        let id = [7u8; 16];
        let expected = source_bytes(Raw(Some(Logical::Uuid), Physical::Bytes(&id)));

        for written in [
            frame!(logical(Logical::Uuid, id)),
            frame!(logical(Logical::Uuid, &id)),
            frame!(logical(Logical::Uuid, id.as_slice())),
        ] {
            assert_eq!(bytes(&written), expected, "each form of the bytes");
        }
    }

    #[test]
    fn writes_a_vec_under_a_uuid() {
        let id = vec![7u8; 16];
        let expected = source_bytes(Raw(Some(Logical::Uuid), Physical::Bytes(&id)));

        assert_eq!(
            bytes(&frame!(logical(Logical::Uuid, &id))),
            expected,
            "a borrowed `Vec<u8>`"
        );
        assert_eq!(
            bytes(&frame!(logical(Logical::Uuid, id))),
            expected,
            "an owned `Vec<u8>`"
        );
    }

    #[test]
    fn writes_a_borrow_of_each_integer() {
        macro_rules! borrows {
            ($($ty:ty),*) => {
                $(
                    let value: $ty = 7;
                    let ty = Logical::Decimal { scale: 2 };
                    assert_eq!(
                        bytes(&frame!(logical(ty, &value))),
                        source_bytes(Raw(Some(ty), Physical::Int(value.into()))),
                        "a `&{}`",
                        stringify!($ty)
                    );
                )*
            };
        }
        borrows!(i8, i16, i32, i64, i128, u8, u16, u32, u64, u128);
    }

    #[test]
    fn writes_a_logical_type_inside_a_map() {
        let seen = frame!({
            "seen": logical(Logical::Timestamp(TimeUnit::Millis), 5i64),
            "next": 1u8,
        });
        let alone = frame!(logical(Logical::Timestamp(TimeUnit::Millis), 5i64));

        assert_eq!(
            bytes(&seen),
            bytes(&frame!({ "seen": &alone, "next": 1u8 })),
            "the value after a logical type should be read as its own"
        );
    }

    #[test]
    fn writes_a_passthrough_of_any_form() {
        assert_eq!(
            bytes(&frame!(passthrough(7u8))),
            [crate::PASSTHROUGH, tags::UINT8, 7],
            "one value"
        );
        assert_eq!(
            bytes(&frame!(passthrough(passthrough(null)))),
            [crate::PASSTHROUGH, crate::PASSTHROUGH, tags::NULL],
            "a passthrough in a passthrough"
        );
        assert!(
            frame!([passthrough({ "a": -7i16 }), 1u8])
                .frame()
                .has_passthrough(),
            "a map in a list"
        );
    }
}

mod given_a_value_with_no_frame {
    use super::*;

    #[test]
    #[should_panic(expected = "duplicate key")]
    fn panics_for_a_repeated_key() {
        frame!({ "a": 1u8, "a": 2u8 });
    }

    #[test]
    #[should_panic(expected = "not valid for its logical type")]
    fn panics_for_a_value_its_logical_type_refuses() {
        frame!(logical(Logical::Uuid, b"short"));
    }

    #[test]
    #[should_panic(expected = "nests deeper")]
    fn panics_for_a_value_that_is_too_deep() {
        let mut deep = frame!(null);
        for _ in 0..=crate::MAX_DEPTH {
            deep = frame!([&deep]);
        }
    }
}

mod given_the_text_of_an_expression {
    use super::super::number_has_its_type;

    #[test]
    fn accepts_a_number_with_its_type() {
        for text in [
            "42u64",
            "-7i16",
            "1_000i32",
            "0xffu8",
            "0b1u8",
            "1.5f64",
            "1e-5f32",
            "1E+5f32",
            "(42u8)",
            "1u8 + x",
            "&7i32",
            "Some(42u8)",
            "Some(-7i16)",
            "vec![1u8, 2]",
            "vec! [1u8,2]",
            "vec![1u8; 2]",
            "&[1u8, 2]",
            "[1u8, 2]",
            "{ 1u8 }",
            "&\n7i32",
            "Some(vec![1u8])",
            "Some (42u8)",
            "vec![Some(1u8)]",
        ] {
            assert!(number_has_its_type(text), "{text} should be accepted");
        }
    }

    #[test]
    fn refuses_a_number_with_no_type() {
        for text in [
            "42",
            "-7",
            "- 7",
            "1_000",
            "0xff",
            "0x1f32",
            "0b1",
            "1.5",
            "1.",
            "1e5",
            "1e-5",
            "0xe-1i32",
            "(42)",
            "!1",
            "&7",
            "*1",
            "1 + x",
            "1.min(2)",
            "1.max(2)",
            "Some(42)",
            "Some(-7)",
            "vec![1, 2]",
            "vec! [1,2]",
            "vec![1; 2]",
            "&[1, 2]",
            "[1, 2]",
            "{ 1 }",
            "&\n7",
            "Some(vec![1])",
            "Some (42)",
            "vec![Some(1)]",
        ] {
            assert!(!number_has_its_type(text), "{text} should be refused");
        }
    }

    #[test]
    fn accepts_an_expression_that_starts_with_no_number() {
        for text in [
            "",
            "-",
            "x",
            "-x",
            "\"42\"",
            "b\"1\"",
            "f(1)",
            "x.0",
            "vec![]",
            "vec![x, 1]",
            "vec![None, Some(1)]",
            "Some(x)",
            "Some(\"1\")",
            "Some",
            "Some1(1)",
            "Option::Some(1)",
            "vec[0]",
            "vec2(1)",
            "if x { 1 } else { 2 }",
        ] {
            assert!(number_has_its_type(text), "{text} should be accepted");
        }
    }
}

#[cfg(feature = "serde")]
mod given_the_serde_writer {
    use quickcheck_macros::quickcheck;
    use serde::Serialize;

    use super::*;

    fn serde_bytes_of(value: &impl Serialize) -> Vec<u8> {
        let buffer = crate::serde::to_vec(value).expect("the value should have a frame");
        buffer.risky_ref().to_vec()
    }

    #[derive(Serialize)]
    struct Person<'a> {
        id: u64,
        name: &'a str,
        age: Option<u8>,
        scores: Vec<i16>,
    }

    /// A struct of any values has the bytes of the same map in `frame!`.
    #[quickcheck]
    fn gives_the_same_bytes(id: u64, name: String, age: u8, a: i16, b: i16) -> bool {
        let with_age = Person {
            id,
            name: &name,
            age: Some(age),
            scores: vec![a, b],
        };
        let without_age = Person {
            id,
            name: &name,
            age: None,
            scores: vec![],
        };

        bytes(&frame!({ "id": id, "name": &name, "age": age, "scores": [a, b] }))
            == serde_bytes_of(&with_age)
            && bytes(&frame!({ "id": id, "name": &name, "age": null, "scores": [] }))
                == serde_bytes_of(&without_age)
    }

    #[test]
    fn gives_the_same_bytes_for_json() {
        let data = serde_json::json!({ "a": [null, true, "x"], "b": { "c": 1.5 } });

        assert_eq!(
            bytes(&frame!({ "a": [null, true, "x"], "b": { "c": 1.5f64 } })),
            serde_bytes_of(&data),
            "the two should agree where JSON can spell the value"
        );
    }
}
