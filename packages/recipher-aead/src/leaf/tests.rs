use super::*;
use crate::plaintext::kinds::{MAX_DATE_DAYS, MAX_TIMESTAMP_NANOS};

#[test]
fn max_len_is_a_header_plus_the_payload() {
    assert_eq!(max_len(&Physical::Text("abc")), 11);
    assert_eq!(max_len(&Physical::Bytes(&[1, 2, 3, 4])), 12);
    assert_eq!(max_len(&Physical::Int(Int::U128(1))), 24);
    // And it bounds what either form writes, envelope included.
    let ty = Logical::from_wire(200, 0);
    for v in [
        Physical::Text("abc"),
        Physical::Bytes(&[1, 2, 3, 4]),
        Physical::Int(Int::U128(u128::MAX)),
        Physical::Float(Float::F64(1.5)),
    ] {
        for form in [Form::Leaf, Form::Frame] {
            // A debug build checks each write against the room, so
            // this also checks that no write passes `max_len`.
            let mut out = Vec::with_capacity(max_len(&v));
            write(ty, v, form, &mut out).expect("writes");
            assert!(out.len() <= max_len(&v), "{v:?}");
        }
    }
}

// A `Vec` that grows frees its old allocation unwiped, so a debug
// build refuses to write past the room it was sized with. These pin
// both checks, so neither can be removed unnoticed.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a Vec sink must be sized with max_len")]
fn a_vec_sink_with_no_room_for_a_byte_panics_in_a_debug_build() {
    let _ = write(None, Physical::Null, Form::Frame, &mut Vec::new());
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a Vec sink must be sized with max_len")]
fn a_vec_sink_with_no_room_for_a_slice_panics_in_a_debug_build() {
    // Room for the tag, which `push` writes, but not for the text.
    let mut out = Vec::with_capacity(1);
    let _ = write_leaf(None, Physical::Text("text"), &mut out);
}

fn leaf(ty: Option<Logical>, v: Physical<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len(&v));
    write_leaf(ty, v, &mut out).expect("writes");
    out
}

/// A leaf in the codec's form, before [`write_leaf`] converts a
/// timestamp to nanoseconds: what a leaf sealed in another unit holds.
fn coded_leaf(ty: Option<Logical>, v: Physical<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len(&v));
    write(ty, v, Form::Leaf, &mut out).expect("writes");
    out
}

fn frame(ty: Option<Logical>, v: Physical<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len(&v));
    write(ty, v, Form::Frame, &mut out).expect("writes");
    out
}

/// Every tag's bytes, pinned. These are the cross-language wire
/// commitment and must never change.
#[test]
fn known_answers() {
    let cases: Vec<(Option<Logical>, Physical<'_>, Vec<u8>)> = vec![
        (None, Physical::Null, vec![0x00]),
        (Some(Logical::Undefined), Physical::Null, vec![0x01]),
        (None, Physical::Bool(false), vec![0x02]),
        (None, Physical::Bool(true), vec![0x03]),
        (
            None,
            Physical::Int(Int::I32(-2)),
            vec![0x04, 0xFE, 0xFF, 0xFF, 0xFF],
        ),
        (
            None,
            Physical::Int(Int::I64(1)),
            vec![0x05, 1, 0, 0, 0, 0, 0, 0, 0],
        ),
        (None, Physical::Int(Int::U32(34)), vec![0x06, 34, 0, 0, 0]),
        (
            None,
            Physical::Int(Int::U64(u64::MAX)),
            vec![0x07, 255, 255, 255, 255, 255, 255, 255, 255],
        ),
        (
            None,
            Physical::Float(Float::F32(1.0)),
            vec![0x08, 0, 0, 0x80, 0x3F],
        ),
        (
            None,
            Physical::Float(Float::F64(-0.0)),
            vec![0x09, 0, 0, 0, 0, 0, 0, 0, 0x80],
        ),
        (None, Physical::Text("hi"), vec![0x0A, b'h', b'i']),
        (None, Physical::Bytes(&[9, 8]), vec![0x0B, 9, 8]),
        (None, Physical::Int(Int::I8(-1)), vec![0x0C, 0xFF]),
        (None, Physical::Int(Int::U8(7)), vec![0x0D, 7]),
        (None, Physical::Int(Int::I16(-2)), vec![0x0E, 0xFE, 0xFF]),
        (None, Physical::Int(Int::U16(258)), vec![0x0F, 2, 1]),
        (
            None,
            Physical::Int(Int::I128(-1)),
            [vec![0x10], vec![0xFF; 16]].concat(),
        ),
        (
            None,
            Physical::Int(Int::U128(1)),
            [vec![0x11, 1], vec![0; 15]].concat(),
        ),
        // 2000-03-01 is 11,017 days after the epoch and 730,180 days from CE.
        (
            Some(Logical::Date),
            Physical::Int(Int::I32(11_017)),
            vec![0x12, 0x44, 0x24, 0x0B, 0x00],
        ),
        // One second and five nanoseconds after the epoch.
        (
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(1_000_000_005)),
            vec![0x13, 1, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0],
        ),
        // 1.50: scale 2 in the flags, mantissa 150.
        (
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I128(150)),
            vec![0x14, 0, 0, 2, 0, 150, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        // -1.5: sign bit set, scale 1, mantissa 15.
        (
            Some(Logical::Decimal { scale: 1 }),
            Physical::Int(Int::I128(-15)),
            vec![0x14, 0, 0, 1, 0x80, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ];
    for (ty, v, expected) in cases {
        assert_eq!(leaf(ty, v), expected, "{ty:?} {v:?}");
        assert_eq!(
            read_leaf(&expected).expect("reads"),
            (ty, v),
            "{ty:?} {v:?}"
        );
    }
}

#[test]
fn a_frame_gives_text_and_bytes_a_length() {
    assert_eq!(
        frame(None, Physical::Text("hi")),
        [0x0A, 2, 0, 0, 0, b'h', b'i']
    );
    assert_eq!(frame(None, Physical::Bytes(&[9])), [0x0B, 1, 0, 0, 0, 9]);
    let (scalar, used) = read(&[0x0A, 1, 0, 0, 0, b'x', 0x00], Form::Frame).expect("reads");
    assert_eq!(scalar, (None, Physical::Text("x")));
    assert_eq!(used, 6);
    // In a leaf the payload runs to the end, so the same bytes are a
    // string holding the length prefix too.
    assert_eq!(leaf(None, Physical::Text("hi")), [0x0A, b'h', b'i']);
}

#[test]
fn the_envelope_carries_logical_types_without_a_tag() {
    let id = [0xAB; 16];
    let bytes = leaf(Some(Logical::Uuid), Physical::Bytes(&id));
    assert_eq!(&bytes[..4], [0xF3, 5, 0, 0x0B]);
    assert_eq!(&bytes[4..], id);
    assert_eq!(
        read_leaf(&bytes).expect("reads"),
        (Some(Logical::Uuid), Physical::Bytes(&id))
    );

    // A leaf sealed in milliseconds holds the envelope, and still reads.
    let ms = coded_leaf(
        Some(Logical::Timestamp(TimeUnit::Millis)),
        Physical::Int(Int::I64(1_700_000_000_000)),
    );
    assert_eq!(&ms[..4], [0xF3, 3, 1, 0x05]);
    assert_eq!(
        read_leaf(&ms).expect("reads"),
        (
            Some(Logical::Timestamp(TimeUnit::Millis)),
            Physical::Int(Int::I64(1_700_000_000_000))
        )
    );

    // In a frame the physical scalar inside the envelope has its length.
    let f = frame(Some(Logical::Uuid), Physical::Bytes(&id));
    assert_eq!(&f[..8], [0xF3, 5, 0, 0x0B, 16, 0, 0, 0]);
}

#[test]
fn an_unknown_logical_type_is_carried_through() {
    let bytes = [0xF3, 200, 9, 0x06, 34, 0, 0, 0];
    let (ty, v) = read_leaf(&bytes).expect("reads");
    assert!(matches!(ty, Some(Logical::Unknown(u)) if u.id() == 200 && u.param() == 9));
    assert_eq!(v, Physical::Int(Int::U32(34)));
    assert_eq!(leaf(ty, v), bytes);
}

#[test]
fn there_is_one_encoding_per_value() {
    // An envelope where a shorthand tag exists is refused.
    assert_eq!(
        read_leaf(&[0xF3, 2, 0, 0x04, 0, 0, 0, 0]),
        Err(ScalarError::Malformed)
    );
    assert_eq!(read_leaf(&[0xF3, 1, 0, 0x00]), Err(ScalarError::Malformed));
    // Id 0 means "no logical type" and has no envelope.
    assert_eq!(read_leaf(&[0xF3, 0, 0, 0x00]), Err(ScalarError::Malformed));
    // A known id with a parameter it cannot take.
    assert_eq!(read_leaf(&[0xF3, 5, 1, 0x0B]), Err(ScalarError::Malformed));
    // The long envelope is reserved.
    assert_eq!(read_leaf(&[0xF4, 5, 0, 0x0B]), Err(ScalarError::Malformed));
    // The writer never produces an envelope for a shorthand type.
    assert_eq!(leaf(Some(Logical::Undefined), Physical::Null), [0x01]);
}

#[test]
fn invalid_values_are_refused_both_ways() {
    let mut out = Vec::new();
    assert_eq!(
        write_leaf(Some(Logical::Uuid), Physical::Bytes(&[0; 15]), &mut out),
        Err(ScalarError::Invalid)
    );
    assert_eq!(
        write_leaf(Some(Logical::Date), Physical::Text("2000-01-01"), &mut out),
        Err(ScalarError::Invalid)
    );
    assert_eq!(
        write_leaf(
            Some(Logical::Date),
            Physical::Int(Int::I64(i64::from(MAX_DATE_DAYS) + 1)),
            &mut out
        ),
        Err(ScalarError::Invalid)
    );
    assert_eq!(
        read_leaf(&[0xF3, 5, 0, 0x0B, 1, 2, 3]),
        Err(ScalarError::Invalid)
    );
    // A DATE payload past the wire's range.
    assert_eq!(
        read_leaf(&[0x12, 0xFF, 0xFF, 0xFF, 0x7F]),
        Err(ScalarError::Invalid)
    );
    // A leap second.
    assert_eq!(
        read_leaf(&[0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xCA, 0x9A, 0x3B]),
        Err(ScalarError::Invalid)
    );
    // A decimal with a scale past 28, and one with reserved flag bits.
    assert_eq!(
        read_leaf(&[0x14, 0, 0, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(ScalarError::Invalid)
    );
    assert_eq!(
        read_leaf(&[0x14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(ScalarError::Malformed)
    );
    // A timestamp count that is in range in nanoseconds.
    assert!(read_leaf(&leaf(
        Some(Logical::Timestamp(TimeUnit::Nanos)),
        Physical::Int(Int::I128(MAX_TIMESTAMP_NANOS))
    ))
    .is_ok());
}

#[test]
fn decimal_negative_zero_reads_as_zero() {
    let neg_zero = [0x14, 0, 0, 2, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        read_leaf(&neg_zero).expect("reads"),
        (
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I128(0))
        )
    );
    // And is never written: zero has no sign.
    assert_eq!(
        leaf(
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I128(0))
        )[4],
        0
    );
}

#[test]
fn malformed_leaves_are_refused() {
    assert_eq!(read_leaf(&[]), Err(ScalarError::Malformed));
    assert_eq!(read_leaf(&[0x06, 1, 2]), Err(ScalarError::Malformed));
    assert_eq!(read_leaf(&[0x00, 0x00]), Err(ScalarError::Malformed));
    assert_eq!(read_leaf(&[0x0A, 0xFF]), Err(ScalarError::Malformed));
    assert_eq!(read_leaf(&[0x16]), Err(ScalarError::Malformed));
    assert_eq!(read_leaf(&[0xF0]), Err(ScalarError::Malformed));
    assert_eq!(
        read(&[0x0A, 5, 0, 0, 0, b'x'], Form::Frame),
        Err(ScalarError::Malformed)
    );
}

#[test]
fn a_frame_length_must_fit_in_u32() {
    // A 4 GiB slice can't be built in a test, so the length check is a
    // helper, checked at its edges; `write` calls it before writing.
    assert_eq!(length_prefix(Form::Frame, 0), Ok(Some(0)));
    assert_eq!(
        length_prefix(Form::Frame, u32::MAX as usize),
        Ok(Some(u32::MAX))
    );
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(
            length_prefix(Form::Frame, u32::MAX as usize + 1),
            Err(ScalarError::TooLong)
        );
        // A leaf has no prefix, so no limit.
        assert_eq!(length_prefix(Form::Leaf, u32::MAX as usize + 1), Ok(None));
    }
    let mut out = Vec::with_capacity(max_len(&Physical::Text("")));
    assert!(write(None, Physical::Text(""), Form::Frame, &mut out).is_ok());
    assert_eq!(out, [0x0A, 0, 0, 0, 0]);
}

#[test]
fn the_reserved_decimal_flags_are_every_other_bit() {
    assert_eq!(DECIMAL_RESERVED, !(DECIMAL_SIGN | DECIMAL_SCALE_MASK));
}

#[test]
fn an_invalid_value_writes_nothing() {
    let mut out = vec![0xAB];
    assert_eq!(
        write(
            Some(Logical::Uuid),
            Physical::Bytes(&[0; 15]),
            Form::Frame,
            &mut out
        ),
        Err(ScalarError::Invalid)
    );
    assert_eq!(out, [0xAB]);
}

/// The scalar vectors of the cross-language corpus, read by this codec
/// in frame form and written back. Container vectors (`0xF0`–`0xF2`)
/// belong to the frame, not the codec.
#[test]
fn the_conformance_corpus_round_trips_through_the_codec() {
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../conformance/recipher-aead/value-conformance.json"
    ))
    .expect("corpus");
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    };
    let is_scalar = |b: &[u8]| b.first().is_some_and(|t| !(0xF0..=0xF2).contains(t));

    let mut checked = 0;
    for v in corpus["vectors"].as_array().expect("vectors") {
        let name = v["name"].as_str().expect("name");
        let bytes = hex(v["transport"].as_str().expect("transport"));
        if !is_scalar(&bytes) {
            continue;
        }
        let ((ty, value), used) = read(&bytes, Form::Frame).expect(name);
        assert_eq!(used, bytes.len(), "{name}");
        let mut out = Vec::with_capacity(max_len(&value));
        write(ty, value, Form::Frame, &mut out).expect(name);
        assert_eq!(out, bytes, "{name}");
        checked += 1;
    }
    assert!(checked > 20, "only {checked} scalar vectors");

    // A normalized vector reads, and writes back as its canonical bytes.
    // A typed null is written back as the plain null, as a frame writer
    // writes it, and its typed form back as itself.
    let mut typed_nulls = 0;
    for v in corpus["normalized"].as_array().expect("normalized") {
        let name = v["name"].as_str().expect("name");
        let bytes = hex(v["transport"].as_str().expect("transport"));
        let canonical = hex(v["reencode"].as_str().expect("reencode"));
        let (item, used) = read_item(&bytes, Form::Frame).expect(name);
        assert_eq!(used, bytes.len(), "{name}");
        let mut out = Vec::new();
        match item {
            Item::Scalar(ty, value) => {
                out.reserve(max_len(&value));
                write(ty, value, Form::Frame, &mut out).expect(name);
            }
            Item::TypedNull(ty) => {
                out.reserve(max_len(&Physical::Null));
                write(None, Physical::Null, Form::Frame, &mut out).expect(name);
                let mut typed = Vec::new();
                write_typed_null(ty, &mut typed);
                assert_eq!(typed, bytes, "{name}");
                typed_nulls += 1;
            }
        }
        assert_eq!(out, canonical, "{name}");
    }
    assert!(typed_nulls > 5, "only {typed_nulls} typed null vectors");

    for v in corpus["malformed"].as_array().expect("malformed") {
        let name = v["name"].as_str().expect("name");
        let bytes = hex(v["transport"].as_str().expect("transport"));
        if !is_scalar(&bytes) {
            continue;
        }
        // Refused outright, or a valid scalar followed by trailing bytes.
        match read_item(&bytes, Form::Frame) {
            Err(_) => {}
            Ok((_, used)) => assert!(used < bytes.len(), "{name}"),
        }
    }
}

#[test]
fn the_wire_timestamp_is_seconds_and_nanos() {
    // A negative count splits into floor seconds and a positive remainder.
    let bytes = leaf(
        Some(Logical::Timestamp(TimeUnit::Nanos)),
        Physical::Int(Int::I128(-1)),
    );
    assert_eq!(
        bytes,
        [0x13, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x9A, 0x3B]
    );
    assert_eq!(
        read_leaf(&bytes).expect("reads"),
        (
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(-1))
        )
    );
}

/// The `DATE` and `TIMESTAMP` payloads, pinned to the bytes chrono's
/// `num_days_from_ce`, `timestamp` and `timestamp_subsec_nanos` wrote
/// before the move to jiff, so values sealed then still open.
#[cfg(all(feature = "jiff", feature = "rust_decimal"))]
#[test]
fn shorthand_payloads_match_the_date_timestamp_and_rust_decimal_layouts() {
    use crate::plaintext::kinds::{decimal as dec, jiff as conv};
    use rust_decimal::Decimal;

    let date = jiff::civil::Date::constant(1899, 12, 31);
    let bytes = leaf(
        Some(Logical::Date),
        Physical::Int(Int::I32(conv::date_days(date))),
    );
    assert_eq!(bytes[1..], 693_595i32.to_le_bytes());

    // Seven seconds before the epoch, plus 123,456,789 nanoseconds:
    // the seconds round towards negative infinity, and the
    // nanoseconds are what is past them.
    let ts = jiff::Timestamp::from_nanosecond(-7_000_000_000 + 123_456_789).expect("timestamp");
    let bytes = leaf(
        Some(Logical::Timestamp(TimeUnit::Nanos)),
        Physical::Int(Int::I128(conv::timestamp_nanos(ts).expect("count"))),
    );
    assert_eq!(bytes[1..9], (-7i64).to_le_bytes());
    assert_eq!(bytes[9..], 123_456_789u32.to_le_bytes());

    for s in [
        "0",
        "-1234.5678",
        "79228162514264337593543950335",
        "-0.0000000000000000000000000001",
    ] {
        let d: Decimal = s.parse().expect("decimal");
        let (scale, mantissa) = dec::parts(d);
        let bytes = leaf(
            Some(Logical::Decimal { scale }),
            Physical::Int(Int::I128(mantissa)),
        );
        assert_eq!(bytes[1..], d.serialize(), "{s}");
        let (ty, v) = read_leaf(&bytes).expect("reads");
        assert_eq!(ty, Some(Logical::Decimal { scale }));
        assert_eq!(v, Physical::Int(Int::I128(mantissa)));
    }
}

use quickcheck_macros::quickcheck;

/// A decimal negative zero: the one decided case that reads back as a
/// different encoding (zero, written without the sign).
fn is_negative_zero_decimal(b: &[u8]) -> bool {
    b.len() == 17 && b[0] == tags::DECIMAL && b[4] & 0x80 != 0 && b[5..].iter().all(|&x| x == 0)
}

/// Whatever `read` accepts in either form writes back to the bytes it
/// read, so no value has a second encoding.
fn reads_then_writes_back(bytes: &[u8]) -> bool {
    [Form::Leaf, Form::Frame]
        .into_iter()
        .all(|form| match read(bytes, form) {
            Err(_) => true,
            Ok(((ty, v), used)) => {
                let mut out = Vec::with_capacity(max_len(&v));
                write(ty, v, form, &mut out).is_ok()
                    && (out == bytes[..used] || is_negative_zero_decimal(&bytes[..used]))
            }
        })
}

#[quickcheck]
fn any_tagged_input_reads_without_panic_and_has_one_encoding(
    tag: u8,
    id: u8,
    param: u8,
    rest: Vec<u8>,
) -> bool {
    let tag = tag % 0x15; // the shorthand table, 0x00..=0x14
    let plain = [&[tag][..], &rest[..]].concat();
    let envelope = [&[tags::LOGICAL, id % 8, param % 32, tag][..], &rest[..]].concat();
    reads_then_writes_back(&plain) && reads_then_writes_back(&envelope)
}

/// The sign and word of an int scalar, so values compare across the
/// width the reader returns.
fn int_value(v: Physical<'_>) -> Option<(bool, u128)> {
    match v {
        Physical::Int(i) => Some(i.sign_and_word()),
        _ => None,
    }
}

#[quickcheck]
fn generated_logical_values_round_trip_and_refuse_every_prefix(n: i64, scale: u8) -> bool {
    let cases = [
        // Within the wire's date range either way.
        (Logical::Date, Int::I64(n % i64::from(MAX_DATE_DAYS))),
        (Logical::Timestamp(TimeUnit::Nanos), Int::I64(n)),
        // Within the wire's range in milliseconds, through the envelope.
        (
            Logical::Timestamp(TimeUnit::Millis),
            Int::I64(n % 253_402_207_200_000),
        ),
        (Logical::Decimal { scale: scale % 29 }, Int::I64(n)),
    ];
    cases.into_iter().all(|(ty, int)| {
        [Form::Frame, Form::Leaf].into_iter().all(|form| {
            let mut bytes = Vec::with_capacity(max_len(&Physical::Int(int)));
            write(Some(ty), Physical::Int(int), form, &mut bytes).expect("writes");
            let read_back = read(&bytes, form).is_ok_and(|((t, v), used)| {
                t == Some(ty) && int_value(v) == Some(int.sign_and_word()) && used == bytes.len()
            });
            let prefixes_refused = (0..bytes.len()).all(|k| read(&bytes[..k], form).is_err());
            read_back && prefixes_refused
        })
    })
}

#[test]
fn an_envelope_in_a_frame_reads_back_with_its_length() {
    let id = [0xAB; 16];
    let mut f = frame(Some(Logical::Uuid), Physical::Bytes(&id));
    let written = f.len();
    f.push(tags::NULL); // the next node in the frame
    let (scalar, used) = read(&f, Form::Frame).expect("reads");
    assert_eq!(scalar, (Some(Logical::Uuid), Physical::Bytes(&id)));
    assert_eq!(used, written);

    let unknown = Logical::from_wire(200, 9);
    let mut f = frame(unknown, Physical::Text("hi"));
    let written = f.len();
    f.push(tags::NULL);
    let (scalar, used) = read(&f, Form::Frame).expect("reads");
    assert_eq!(scalar, (unknown, Physical::Text("hi")));
    assert_eq!(used, written);
}

#[test]
fn a_shorthand_type_uses_its_tag_at_any_int_width() {
    let date = Some(Logical::Date);
    let wide = leaf(date, Physical::Int(Int::I64(11_017)));
    assert_eq!(wide, leaf(date, Physical::Int(Int::I32(11_017))));
    assert_eq!(
        read_leaf(&wide).expect("reads"),
        (date, Physical::Int(Int::I32(11_017)))
    );

    let ns = Some(Logical::Timestamp(TimeUnit::Nanos));
    assert_eq!(leaf(ns, Physical::Int(Int::U64(5)))[0], tags::TIMESTAMP);

    let dec = Some(Logical::Decimal { scale: 2 });
    let bytes = leaf(dec, Physical::Int(Int::I16(-150)));
    assert_eq!(bytes[0], tags::DECIMAL);
    assert_eq!(
        read_leaf(&bytes).expect("reads"),
        (dec, Physical::Int(Int::I128(-150)))
    );
}

#[test]
fn every_shorthand_type_is_refused_in_an_envelope() {
    let zero = [0u8; 16];
    // Timestamp in nanoseconds (param 3) over INT128.
    let ns = [&[0xF3, 3, 3, 0x10][..], &zero].concat();
    assert_eq!(read_leaf(&ns), Err(ScalarError::Malformed));
    // Decimal with scale 2 over INT128.
    let dec = [&[0xF3, 4, 2, 0x10][..], &zero].concat();
    assert_eq!(read_leaf(&dec), Err(ScalarError::Malformed));
    // Timestamp in milliseconds (param 1) has no shorthand, so the
    // same shape reads.
    let ms = [&[0xF3, 3, 1, 0x10][..], &zero].concat();
    assert!(read_leaf(&ms).is_ok());
}

#[test]
fn an_envelope_holds_only_a_plain_physical_scalar() {
    // Another envelope inside an envelope.
    assert_eq!(
        read_leaf(&[0xF3, 200, 0, 0xF3, 200, 0, 0x00]),
        Err(ScalarError::Malformed)
    );
    // A shorthand tag inside an envelope.
    assert_eq!(
        read_leaf(&[0xF3, 200, 0, 0x01]),
        Err(ScalarError::Malformed)
    );
    assert_eq!(
        read_leaf(&[0xF3, 200, 0, 0x12, 0x44, 0x24, 0x0B, 0x00]),
        Err(ScalarError::Malformed)
    );
    // An unknown tag, a typed null, and no tag at all.
    assert_eq!(
        read_leaf(&[0xF3, 200, 0, 0x16]),
        Err(ScalarError::Malformed)
    );
    assert_eq!(
        read_leaf_item(&[0xF3, 200, 0, tags::TYPED_NULL, tags::INT8]),
        Err(ScalarError::Malformed)
    );
    assert_eq!(read_leaf(&[0xF3, 200, 0]), Err(ScalarError::Malformed));
}

#[test]
fn a_date_far_below_the_epoch_is_refused_not_overflowed() {
    // `i32::MIN` days from the common era.
    assert_eq!(
        read_leaf(&[0x12, 0x00, 0x00, 0x00, 0x80]),
        Err(ScalarError::Invalid)
    );
}

#[test]
fn a_leaf_of_only_the_text_or_bytes_tag_is_empty() {
    assert_eq!(read_leaf(&[tags::STRING]), Ok((None, Physical::Text(""))));
    assert_eq!(read_leaf(&[tags::BYTES]), Ok((None, Physical::Bytes(&[]))));
}

fn typed_null(ty: FixedType) -> Vec<u8> {
    let mut out = Vec::new();
    write_typed_null(ty, &mut out);
    out
}

fn fixed(ty: Option<Logical>, width: Width) -> FixedType {
    FixedType::new(ty, width).expect("fixed width")
}

/// Every fixed-width type's typed null, pinned, beside a value of the
/// type: the cross-language wire commitment, and the same length.
#[test]
fn typed_null_known_answers() {
    use tags::TYPED_NULL as T;
    let ms = Logical::Timestamp(TimeUnit::Millis);
    let unknown = Logical::from_wire(200, 9);
    let cases: Vec<(FixedType, Vec<u8>, Physical<'_>)> = vec![
        (
            FixedType::plain(Width::I8).expect("fixed"),
            vec![T, 0x0C],
            Physical::Int(Int::I8(-1)),
        ),
        (
            FixedType::plain(Width::U8).expect("fixed"),
            vec![T, 0x0D],
            Physical::Int(Int::U8(1)),
        ),
        (
            FixedType::plain(Width::I16).expect("fixed"),
            vec![T, 0x0E, 0],
            Physical::Int(Int::I16(1)),
        ),
        (
            FixedType::plain(Width::U16).expect("fixed"),
            vec![T, 0x0F, 0],
            Physical::Int(Int::U16(1)),
        ),
        (
            FixedType::plain(Width::I32).expect("fixed"),
            vec![T, 0x04, 0, 0, 0],
            Physical::Int(Int::I32(1)),
        ),
        (
            FixedType::plain(Width::U32).expect("fixed"),
            vec![T, 0x06, 0, 0, 0],
            Physical::Int(Int::U32(1)),
        ),
        (
            FixedType::plain(Width::F32).expect("fixed"),
            vec![T, 0x08, 0, 0, 0],
            Physical::Float(Float::F32(1.5)),
        ),
        (
            FixedType::plain(Width::I64).expect("fixed"),
            vec![T, 0x05, 0, 0, 0, 0, 0, 0, 0],
            Physical::Int(Int::I64(1)),
        ),
        (
            FixedType::plain(Width::U64).expect("fixed"),
            vec![T, 0x07, 0, 0, 0, 0, 0, 0, 0],
            Physical::Int(Int::U64(1)),
        ),
        (
            FixedType::plain(Width::F64).expect("fixed"),
            vec![T, 0x09, 0, 0, 0, 0, 0, 0, 0],
            Physical::Float(Float::F64(1.5)),
        ),
        (
            FixedType::plain(Width::I128).expect("fixed"),
            [&[T, 0x10][..], &[0; 15]].concat(),
            Physical::Int(Int::I128(1)),
        ),
        (
            FixedType::plain(Width::U128).expect("fixed"),
            [&[T, 0x11][..], &[0; 15]].concat(),
            Physical::Int(Int::U128(1)),
        ),
        (
            fixed(Some(Logical::Date), Width::I32),
            vec![T, 0x12, 0, 0, 0],
            Physical::Int(Int::I32(11_017)),
        ),
        (
            fixed(Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128),
            [&[T, 0x13][..], &[0; 11]].concat(),
            Physical::Int(Int::I128(1_000_000_005)),
        ),
        (
            fixed(Some(Logical::Decimal { scale: 0 }), Width::I128),
            [&[T, 0x14][..], &[0; 15]].concat(),
            Physical::Int(Int::I128(150)),
        ),
        // Through the envelope: the envelope's header, then the
        // physical tag, then the padding.
        (
            fixed(Some(ms), Width::I64),
            [&[T, 0xF3, 3, 1, 0x05][..], &[0; 7]].concat(),
            Physical::Int(Int::I64(1_700_000_000_000)),
        ),
        // A uuid's sixteen bytes are fixed by its type: no length.
        (
            fixed(Some(Logical::Uuid), Width::Bytes16),
            [&[T, 0xF3, 5, 0, 0x0B][..], &[0; 15]].concat(),
            Physical::Bytes(&[0xAB; 16]),
        ),
        (
            fixed(unknown, Width::F32),
            vec![T, 0xF3, 200, 9, 0x08, 0, 0, 0],
            Physical::Float(Float::F32(1.5)),
        ),
    ];
    for (ty, expected, value) in cases {
        assert_eq!(typed_null(ty), expected, "{ty:?}");
        assert_eq!(typed_null_len(ty), expected.len(), "{ty:?}");
        assert_eq!(
            read_leaf_item(&expected).expect("reads"),
            Item::TypedNull(ty),
            "{ty:?}"
        );
        // A frame carries the same bytes, and reads to where they end.
        let framed = [&expected[..], &[tags::NULL]].concat();
        assert_eq!(
            read_item(&framed, Form::Frame).expect("reads"),
            (Item::TypedNull(ty), expected.len()),
            "{ty:?}"
        );
        // As long as a value of the type in the codec's form.
        let present = coded_leaf(ty.logical(), value);
        assert_eq!(present.len(), expected.len(), "{ty:?}");
        // And sealed, as long as the leaf a value of the type seals to:
        // the point of it.
        assert_eq!(
            typed_null(sealed_null_type(ty)).len(),
            leaf(ty.logical(), value).len(),
            "{ty:?}"
        );
        assert_eq!(FixedType::of(ty.logical(), &value), Some(ty), "{ty:?}");
    }
}

/// `write_typed_null` writes from a zero of the type, so every
/// [`FixedType`] must admit its zero.
#[test]
fn every_fixed_type_admits_its_zero() {
    let widths = [
        Width::I8,
        Width::I16,
        Width::I32,
        Width::I64,
        Width::I128,
        Width::U8,
        Width::U16,
        Width::U32,
        Width::U64,
        Width::U128,
        Width::F32,
        Width::F64,
        Width::Bytes16,
    ];
    let types = [
        None,
        Some(Logical::Undefined),
        Some(Logical::Date),
        Some(Logical::Timestamp(TimeUnit::Seconds)),
        Some(Logical::Timestamp(TimeUnit::Millis)),
        Some(Logical::Timestamp(TimeUnit::Micros)),
        Some(Logical::Timestamp(TimeUnit::Nanos)),
        Some(Logical::Decimal { scale: 28 }),
        Some(Logical::Uuid),
        Logical::from_wire(200, 9),
    ];
    let mut checked = 0;
    for ty in types {
        for width in widths {
            let Some(fixed) = FixedType::new(ty, width) else {
                continue;
            };
            let mut out = Vec::with_capacity(max_len(&width.zero()));
            assert!(
                write(fixed.logical(), width.zero(), Form::Leaf, &mut out).is_ok(),
                "{fixed:?}"
            );
            assert_eq!(typed_null(fixed).len(), out.len(), "{fixed:?}");
            let mut sealed = Vec::with_capacity(max_len(&width.zero()));
            assert!(
                write_leaf(fixed.logical(), width.zero(), &mut sealed).is_ok(),
                "{fixed:?}"
            );
            assert_eq!(
                typed_null(sealed_null_type(fixed)).len(),
                sealed.len(),
                "{fixed:?}"
            );
            assert_eq!(
                read_leaf_item(&typed_null(fixed)),
                Ok(Item::TypedNull(fixed))
            );
            checked += 1;
        }
    }
    assert!(checked > 40, "only {checked}");
}

/// A timestamp is sealed in nanoseconds: an instant in seconds,
/// milliseconds or microseconds seals to the leaf of the same instant
/// in nanoseconds, over any int width.
#[test]
fn a_timestamp_in_any_unit_seals_as_nanoseconds() {
    let nanos = |n: i128| {
        leaf(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(n)),
        )
    };
    let cases = [
        (TimeUnit::Seconds, Int::I64(1), 1_000_000_000),
        (TimeUnit::Seconds, Int::I32(-7), -7_000_000_000),
        (TimeUnit::Millis, Int::I64(123), 123_000_000),
        (TimeUnit::Millis, Int::I64(-1), -1_000_000),
        (TimeUnit::Micros, Int::I64(1), 1_000),
        (TimeUnit::Micros, Int::U32(5), 5_000),
        (TimeUnit::Nanos, Int::I64(42), 42),
    ];
    for (unit, count, expected) in cases {
        let sealed = leaf(Some(Logical::Timestamp(unit)), Physical::Int(count));
        assert_eq!(sealed, nanos(expected), "{unit:?} {count:?}");
        assert_eq!(sealed[0], tags::TIMESTAMP, "{unit:?}");
        assert_eq!(
            read_leaf(&sealed).expect("reads"),
            (
                Some(Logical::Timestamp(TimeUnit::Nanos)),
                Physical::Int(Int::I128(expected))
            ),
        );
    }
    // An instant out of range in nanoseconds is still refused.
    let mut out = Vec::with_capacity(max_len(&Physical::Int(Int::I64(i64::MAX))));
    assert_eq!(
        write_leaf(
            Some(Logical::Timestamp(TimeUnit::Seconds)),
            Physical::Int(Int::I64(i64::MAX)),
            &mut out
        ),
        Err(ScalarError::Invalid)
    );
    assert!(out.is_empty());
    // A frame keeps the unit it was given.
    assert_eq!(
        &frame(
            Some(Logical::Timestamp(TimeUnit::Millis)),
            Physical::Int(Int::I64(123))
        )[..4],
        [0xF3, 3, 1, 0x05]
    );
}

/// A timestamp's typed null is sealed as a nanosecond timestamp's,
/// whatever its unit, and every other type's as it is.
#[test]
fn a_timestamp_typed_null_is_sealed_at_the_nanosecond_width() {
    let ns = fixed(Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128);
    for unit in [TimeUnit::Seconds, TimeUnit::Millis, TimeUnit::Micros] {
        for width in [Width::I32, Width::I64, Width::U64] {
            let ty = fixed(Some(Logical::Timestamp(unit)), width);
            assert_eq!(sealed_null_type(ty), ns, "{ty:?}");
        }
    }
    assert_eq!(sealed_null_type(ns), ns);
    assert_eq!(typed_null(ns).len(), 13);
    for ty in [
        fixed(None, Width::I64),
        fixed(Some(Logical::Date), Width::I32),
        fixed(Some(Logical::Uuid), Width::Bytes16),
    ] {
        assert_eq!(sealed_null_type(ty), ty, "{ty:?}");
    }
    // A typed null sealed in milliseconds still reads.
    let ms = fixed(Some(Logical::Timestamp(TimeUnit::Millis)), Width::I64);
    let old = typed_null(ms);
    assert_eq!(old.len(), 12);
    assert_eq!(read_leaf_item(&old), Ok(Item::TypedNull(ms)));
}

#[test]
fn a_typed_null_is_not_a_scalar() {
    let null_date = typed_null(fixed(Some(Logical::Date), Width::I32));
    assert_eq!(read_leaf(&null_date), Err(ScalarError::Malformed));
    assert_eq!(read(&null_date, Form::Frame), Err(ScalarError::Malformed));
    // And a scalar reads through `read_item` as a scalar.
    assert_eq!(
        read_leaf_item(&[0x06, 34, 0, 0, 0]),
        Ok(Item::Scalar(None, Physical::Int(Int::U32(34))))
    );
    assert_eq!(
        read_leaf_item(&[0x00]),
        Ok(Item::Scalar(None, Physical::Null))
    );
}

/// Every absence has one encoding, so a key-holding writer cannot pass
/// another plaintext off as one.
#[test]
fn a_typed_null_is_read_strictly() {
    use tags::TYPED_NULL as T;
    let refused: &[&[u8]] = &[
        // No header, and a header with no padding.
        &[T],
        &[T, 0x06],
        // Padding that is not zero, short, or followed by more.
        &[T, 0x06, 0, 1, 0],
        &[T, 0x06, 0, 0],
        &[T, 0x06, 0, 0, 0, 0],
        &[T, 0x12, 0, 0, 0, 0],
        // A tag with no typed null: null, undefined, bool, text, bytes,
        // another typed null, an unknown tag.
        &[T, 0x00],
        &[T, 0x01],
        &[T, 0x02],
        &[T, 0x03],
        &[T, 0x0A],
        &[T, 0x0B],
        &[T, T, 0x06, 0, 0, 0],
        &[T, 0x16],
        // An envelope where a shorthand tag exists (a date), with no
        // logical type (id 0), and over the reserved long envelope.
        &[T, 0xF3, 2, 0, 0x04, 0, 0, 0],
        &[T, 0xF3, 0, 0, 0x04, 0, 0, 0],
        &[T, 0xF4, 200, 0, 0x04, 0, 0, 0],
        // A logical type over a physical type it cannot ride on: a
        // uuid over an int, a millisecond timestamp over a float, an
        // unknown type over a bool, text or bytes; and plain bytes.
        &[T, 0xF3, 5, 0, 0x04, 0, 0, 0],
        &[T, 0xF3, 3, 1, 0x09, 0, 0, 0, 0, 0, 0, 0],
        &[T, 0xF3, 200, 0, 0x02],
        &[T, 0xF3, 200, 0, 0x0A],
        &[
            T, 0xF3, 200, 0, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        &[T, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // A uuid's typed null with a length, as a frame gives bytes.
        &[T, 0xF3, 5, 0, 0x0B, 16, 0, 0, 0],
    ];
    for bytes in refused {
        assert_eq!(
            read_leaf_item(bytes),
            Err(ScalarError::Malformed),
            "{bytes:?}"
        );
    }
}

/// Whatever `read_item` accepts after a typed null tag writes back to
/// the bytes it read: one encoding per absence.
#[quickcheck]
fn any_typed_null_input_reads_without_panic_and_has_one_encoding(
    tag: u8,
    id: u8,
    param: u8,
    rest: Vec<u8>,
) -> bool {
    let tag = tag % 0x16;
    // Mostly zero padding, so the accepting path is exercised too.
    let rest: Vec<u8> = rest.iter().map(|&b| if b < 0xF0 { 0 } else { b }).collect();
    let plain = [&[tags::TYPED_NULL, tag][..], &rest[..]].concat();
    let envelope = [
        &[tags::TYPED_NULL, tags::LOGICAL, id % 8, param % 32, tag][..],
        &rest,
    ]
    .concat();
    [plain, envelope].iter().all(|bytes| {
        [Form::Leaf, Form::Frame]
            .into_iter()
            .all(|form| match read_item(bytes, form) {
                Err(_) => true,
                Ok((Item::TypedNull(ty), used)) => typed_null(ty) == bytes[..used],
                Ok((Item::Scalar(..), _)) => false,
            })
    })
}

#[test]
fn scalar_errors_display_and_are_errors() {
    fn is_error<E: core::error::Error>(_: &E) {}
    is_error(&ScalarError::Malformed);
    assert_eq!(
        ScalarError::Invalid.to_string(),
        "value is not valid for its logical type"
    );
    assert_eq!(
        ScalarError::TooLong.to_string(),
        "text or bytes too long for a u32 length"
    );
    assert_eq!(ScalarError::Malformed.to_string(), "malformed scalar");
}
