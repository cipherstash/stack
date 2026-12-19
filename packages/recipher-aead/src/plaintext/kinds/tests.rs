use super::strip_trailing_zeros;

#[test]
fn strip_trailing_zeros_edge_cases() {
    assert_eq!(strip_trailing_zeros(0), (0, 0));
    for d in 1u128..=9 {
        assert_eq!(strip_trailing_zeros(d), (d, 0), "input {d}");
    }
    for k in 0..=28u32 {
        assert_eq!(strip_trailing_zeros(10u128.pow(k)), (1, k as i32), "10^{k}");
    }
    let u96_max = (1u128 << 96) - 1;
    assert_eq!(strip_trailing_zeros(u96_max), (u96_max, 0));
    assert_eq!(strip_trailing_zeros(12_340_000), (1234, 4));
    assert_eq!(strip_trailing_zeros(50), (5, 1));
    assert_eq!(strip_trailing_zeros(100_500), (1005, 2));
    assert_eq!(strip_trailing_zeros(9 * 10u128.pow(28)), (9, 28));
    let largest = 10u128.pow(29) - 1;
    assert_eq!(strip_trailing_zeros(largest), (largest, 0));
}

/// Above the limit the result would be incomplete, so a debug build
/// refuses the input rather than return it.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "a decimal mantissa is below 10^29")]
fn strip_trailing_zeros_refuses_a_mantissa_of_10_to_the_29_in_debug() {
    strip_trailing_zeros(10u128.pow(29));
}

use super::*;

#[test]
fn a_fixed_type_is_normalised_to_how_its_leaf_is_written() {
    let fixed = |ty, width| FixedType::new(ty, width).expect("fixed width");
    // A tag of its own fixes the width, and a decimal's scale.
    assert_eq!(
        fixed(Some(Logical::Date), Width::I64),
        fixed(Some(Logical::Date), Width::I32)
    );
    assert_eq!(fixed(Some(Logical::Date), Width::U8).width(), Width::I32);
    let ns = Some(Logical::Timestamp(TimeUnit::Nanos));
    assert_eq!(fixed(ns, Width::I64).width(), Width::I128);
    assert_eq!(
        fixed(Some(Logical::Decimal { scale: 2 }), Width::I64),
        fixed(Some(Logical::Decimal { scale: 0 }), Width::I128)
    );
    // Through the envelope, the width is the value's own.
    let ms = Some(Logical::Timestamp(TimeUnit::Millis));
    assert_eq!(fixed(ms, Width::I64).width(), Width::I64);
    assert_ne!(fixed(ms, Width::I64), fixed(ms, Width::I32));
    let unknown = Logical::from_wire(200, 9);
    assert_eq!(fixed(unknown, Width::F32).logical(), unknown);
    assert_eq!(
        FixedType::plain(Width::U8).map(FixedType::logical),
        Some(None)
    );
    // Plain bytes, even sixteen of them, are variable width.
    assert_eq!(FixedType::plain(Width::Bytes16), None);
    assert_eq!(
        fixed(Some(Logical::Uuid), Width::Bytes16).width(),
        Width::Bytes16
    );
}

#[test]
fn a_type_not_over_a_fixed_width_physical_type_has_no_fixed_type() {
    assert_eq!(FixedType::new(Some(Logical::Uuid), Width::U128), None);
    let unknown = Logical::from_wire(200, 0);
    assert_eq!(FixedType::new(unknown, Width::Bytes16), None);
    assert_eq!(FixedType::new(Some(Logical::Date), Width::Bytes16), None);
    assert_eq!(FixedType::new(Some(Logical::Undefined), Width::U8), None);
    assert_eq!(FixedType::new(Some(Logical::Date), Width::F64), None);
    assert_eq!(
        FixedType::new(Some(Logical::Timestamp(TimeUnit::Millis)), Width::F64),
        None
    );
    assert_eq!(
        FixedType::new(Some(Logical::Decimal { scale: 2 }), Width::F32),
        None
    );
    assert_eq!(Width::of(&Physical::Bytes(&[0; 16])), Some(Width::Bytes16));
    assert_eq!(Width::Bytes16.kind(), Kind::Bytes);
    for v in [
        Physical::Null,
        Physical::Bool(true),
        Physical::Text("x"),
        Physical::Bytes(&[1]),
    ] {
        assert_eq!(Width::of(&v), None);
        assert_eq!(FixedType::of(None, &v), None);
    }
    assert_eq!(Width::of(&Physical::Int(Int::U16(1))), Some(Width::U16));
    assert_eq!(Width::F32.kind(), Kind::Float);
    assert_eq!(Width::I128.kind(), Kind::Int);
}

#[test]
fn every_known_logical_type_round_trips_through_the_wire() {
    let known = [
        Logical::Undefined,
        Logical::Date,
        Logical::Timestamp(TimeUnit::Seconds),
        Logical::Timestamp(TimeUnit::Millis),
        Logical::Timestamp(TimeUnit::Micros),
        Logical::Timestamp(TimeUnit::Nanos),
        Logical::Decimal { scale: 0 },
        Logical::Decimal { scale: 28 },
        Logical::Uuid,
    ];
    for ty in known {
        let (id, param) = ty.to_wire();
        assert_eq!(Logical::from_wire(id, param), Some(ty), "{ty}");
    }
}

#[test]
fn id_zero_is_no_logical_type() {
    assert_eq!(Logical::from_wire(0, 0), None);
    assert_eq!(Logical::from_wire(0, 7), None);
}

#[test]
fn a_known_id_with_a_bad_parameter_is_refused() {
    assert_eq!(Logical::from_wire(1, 1), None);
    assert_eq!(Logical::from_wire(2, 1), None);
    assert_eq!(Logical::from_wire(3, 4), None);
    assert_eq!(Logical::from_wire(4, 29), None);
    assert_eq!(Logical::from_wire(5, 1), None);
}

#[test]
fn an_unknown_id_is_carried_through() {
    let ty = Logical::from_wire(200, 9).expect("unknown");
    assert!(matches!(ty, Logical::Unknown(u) if u.id() == 200 && u.param() == 9));
    assert_eq!(ty.to_wire(), (200, 9));
    assert!(ty.admits(&Physical::Text("anything")));
}

/// The `KnownLogical` a logical type is named by. Matches exhaustively,
/// so a new `Logical` variant fails to build until it is paired here.
fn known(logical: Logical) -> Option<KnownLogical> {
    match logical {
        Logical::Undefined => Some(KnownLogical::Undefined),
        Logical::Date => Some(KnownLogical::Date),
        Logical::Timestamp(_) => Some(KnownLogical::Timestamp),
        Logical::Decimal { .. } => Some(KnownLogical::Decimal),
        Logical::Uuid => Some(KnownLogical::Uuid),
        Logical::Unknown(_) => None,
    }
}

/// `KnownLogical` and `Logical` name the same types by the same ids,
/// and every id this build knows is a `KnownLogical`, so the two cannot
/// drift apart.
#[test]
fn known_logical_agrees_with_logical_on_every_id() {
    for id in 0..=u8::MAX {
        let known_id = KnownLogical::from_id(id);
        assert_eq!(
            known_id.is_some(),
            (id::UNDEFINED..=id::LAST_KNOWN).contains(&id),
            "id {id}"
        );
        assert_eq!(known_id.map(KnownLogical::id), known_id.map(|_| id));
        // Every logical type with this id, whatever its parameter, is
        // named by the same `KnownLogical`.
        for param in 0..=u8::MAX {
            if let Some(logical) = Logical::from_wire(id, param) {
                assert_eq!(known(logical), known_id, "{logical:?}");
            }
        }
        let unknown = UnknownLogicalId::new(id);
        assert_eq!(unknown.is_some(), id > id::LAST_KNOWN, "id {id}");
        assert_eq!(unknown.map(UnknownLogicalId::get), unknown.map(|_| id));
    }
    assert_eq!(known(Logical::from_wire(200, 0).expect("unknown")), None);
}

/// `kind` names the one kind `admits` accepts a known logical type
/// over, so a binding built from it agrees with what opens.
#[test]
fn kind_is_the_kind_admits_accepts() {
    let samples = [
        Physical::Null,
        Physical::Bool(true),
        Physical::Int(Int::I64(0)),
        Physical::Float(Float::F64(0.0)),
        Physical::Text(""),
        Physical::Bytes(&[0; 16]),
    ];
    let logicals = [
        Logical::Undefined,
        Logical::Date,
        Logical::Timestamp(TimeUnit::Millis),
        Logical::Decimal { scale: 2 },
        Logical::Uuid,
    ];
    for logical in logicals {
        for sample in &samples {
            let kind = known(logical).expect("known").kind();
            assert_eq!(
                logical.admits(sample),
                kind == sample.kind(),
                "{logical:?} over {:?}",
                sample.kind()
            );
        }
    }
}

#[test]
fn admits_checks_the_physical_kind() {
    assert!(Logical::Undefined.admits(&Physical::Null));
    assert!(!Logical::Undefined.admits(&Physical::Bool(false)));
    assert!(Logical::Date.admits(&Physical::Int(Int::I32(0))));
    assert!(!Logical::Date.admits(&Physical::Text("2024-01-01")));
    assert!(Logical::Uuid.admits(&Physical::Bytes(&[0; 16])));
    assert!(!Logical::Uuid.admits(&Physical::Bytes(&[0; 15])));
    assert!(!Logical::Uuid.admits(&Physical::Text("")));
}

#[test]
fn admits_checks_the_range() {
    assert!(Logical::Date.admits(&Physical::Int(Int::I64(MIN_DATE_DAYS.into()))));
    assert!(!Logical::Date.admits(&Physical::Int(Int::I64(i64::from(MIN_DATE_DAYS) - 1))));
    assert!(!Logical::Date.admits(&Physical::Int(Int::U128(u128::MAX))));
    let ns = Logical::Timestamp(TimeUnit::Nanos);
    assert!(ns.admits(&Physical::Int(Int::I128(MAX_TIMESTAMP_NANOS))));
    assert!(!ns.admits(&Physical::Int(Int::I128(MAX_TIMESTAMP_NANOS + 1))));
    assert!(!Logical::Timestamp(TimeUnit::Seconds).admits(&Physical::Int(Int::I128(i128::MAX))));
    assert!(Logical::Decimal { scale: 28 }.admits(&Physical::Int(Int::I128((1 << 96) - 1))));
    assert!(!Logical::Decimal { scale: 28 }.admits(&Physical::Int(Int::I128(1 << 96))));
    assert!(!Logical::Decimal { scale: 29 }.admits(&Physical::Int(Int::I8(1))));
    // The other two edges of the wire ranges.
    assert!(Logical::Date.admits(&Physical::Int(Int::I32(MAX_DATE_DAYS))));
    assert!(!Logical::Date.admits(&Physical::Int(Int::I64(i64::from(MAX_DATE_DAYS) + 1))));
    assert!(ns.admits(&Physical::Int(Int::I128(MIN_TIMESTAMP_NANOS))));
    assert!(!ns.admits(&Physical::Int(Int::I128(MIN_TIMESTAMP_NANOS - 1))));
}

#[test]
fn floats_compare_by_bit_pattern() {
    assert_ne!(Float::F64(-0.0), Float::F64(0.0));
    assert_eq!(Float::F64(f64::NAN), Float::F64(f64::NAN));
    assert_eq!(Float::F32(1.5), Float::F32(1.5));
    assert_ne!(Float::F32(-0.0), Float::F32(0.0));
    assert_ne!(Float::F32(1.0), Float::F64(1.0));
    assert_ne!(Physical::Int(Int::I8(34)), Physical::Int(Int::U64(34)));
}

#[test]
fn ints_compare_by_width_sign_and_value() {
    assert_eq!(Int::I8(-1), Int::I8(-1));
    assert_ne!(Int::I8(-1), Int::I8(1));
    assert_ne!(Int::I8(-1), Int::I128(-1));
    assert_ne!(Int::I8(-1), Int::U8(255));
    assert_eq!(Int::U128(u128::MAX), Int::U128(u128::MAX));
    assert_ne!(Int::U128(u128::MAX), Int::I128(-1));
}

#[test]
fn every_physical_kind_compares_to_itself_and_nothing_else() {
    let kinds = [
        Physical::Null,
        Physical::Bool(true),
        Physical::Int(Int::I32(1)),
        Physical::Float(Float::F64(1.0)),
        Physical::Text("a"),
        Physical::Bytes(b"a"),
    ];
    for (i, a) in kinds.iter().enumerate() {
        for (j, b) in kinds.iter().enumerate() {
            assert_eq!(a == b, i == j, "{a:?} {b:?}");
        }
    }
    assert_ne!(Physical::Bool(true), Physical::Bool(false));
    assert_ne!(Physical::Text("a"), Physical::Text("b"));
    assert_ne!(Physical::Text("a"), Physical::Text("ab"));
    assert_ne!(Physical::Bytes(b"a"), Physical::Bytes(b"b"));
    assert_ne!(Physical::Bytes(b"a"), Physical::Bytes(b"ab"));
}

#[test]
fn debug_output_is_redacted() {
    for v in [
        format!("{:?}", Physical::Text("secret")),
        format!("{:?}", Physical::Bytes(b"secret")),
        format!("{:?}", Physical::Int(Int::I64(1_234_567))),
        format!("{:?}", Physical::Float(Float::F64(1_234_567.0))),
        format!("{:?}", Physical::Bool(true)),
        format!("{:?}", Int::U8(123)),
    ] {
        assert!(
            !v.contains("secret")
                && !v.contains("1234567")
                && !v.contains("true")
                && !v.contains("123"),
            "{v}"
        );
        assert!(v.contains("***"), "{v}");
    }
    assert!(format!("{:?}", crate::plaintext::Bytes(b"secret")).contains("***"));
    assert!(!format!("{:?}", crate::plaintext::Bytes(b"secret")).contains("secret"));
    let raw = format!(
        "{:?}",
        crate::plaintext::Raw(None, Physical::Text("secret"))
    );
    assert!(raw.contains("***") && !raw.contains("secret"), "{raw}");
    // Only the variant name is the derive's; the type path `type_name`
    // prints before it differs between compiler versions.
    let null = format!("{:?}", Physical::Null);
    assert!(null.ends_with("::Null"), "{null}");
}

#[test]
fn ints_and_floats_zeroize_in_place() {
    let mut i = Int::I64(7);
    i.zeroize();
    assert_eq!(i, Int::I64(0));
    let mut f = Float::F32(1.5);
    f.zeroize();
    assert_eq!(f, Float::F32(0.0));
}

#[test]
fn a_javascript_date_beyond_the_wire_range_is_refused() {
    // `new Date(8.64e15)`: valid in JavaScript, past the wire's range.
    let millis = Logical::Timestamp(TimeUnit::Millis);
    assert!(!millis.admits(&Physical::Int(Int::I64(8_640_000_000_000_000))));
    // The last millisecond of the range, 9999-12-30T22:00:00.999Z, and
    // the one after it.
    assert!(millis.admits(&Physical::Int(Int::I64(253_402_207_200_999))));
    assert!(!millis.admits(&Physical::Int(Int::I64(253_402_207_201_000))));
}

#[test]
fn int_conversions() {
    assert_eq!(Int::U128(u128::MAX).to_i128(), None);
    assert_eq!(Int::I8(-1).to_u128(), None);
    assert_eq!(Int::U128(u128::MAX).to_u128(), Some(u128::MAX));
    assert_eq!(Int::I8(5).to_u128(), Some(5));
    assert_eq!(Int::I8(-1).sign_and_word(), (true, u128::MAX));
    assert_eq!(Int::U128(u128::MAX).sign_and_word(), (false, u128::MAX));
    assert_eq!(Int::U64(34).sign_and_word(), (false, 34));
    assert_eq!(Int::I8(0).sign_and_word(), (false, 0));
}

#[test]
fn every_width_has_one_sign_and_word() {
    // A signed -1 sign-extends to every bit set; an unsigned maximum
    // zero-extends. Either way only a signed value can be negative.
    for v in [
        Int::I8(-1),
        Int::I16(-1),
        Int::I32(-1),
        Int::I64(-1),
        Int::I128(-1),
    ] {
        assert_eq!(v.sign_and_word(), (true, u128::MAX));
    }
    let unsigned = [
        (Int::U8(u8::MAX), u128::from(u8::MAX)),
        (Int::U16(u16::MAX), u128::from(u16::MAX)),
        (Int::U32(u32::MAX), u128::from(u32::MAX)),
        (Int::U64(u64::MAX), u128::from(u64::MAX)),
        (Int::U128(u128::MAX), u128::MAX),
    ];
    for (v, word) in unsigned {
        assert_eq!(v.sign_and_word(), (false, word));
    }
    // The top bit is the sign only for a signed value.
    assert_eq!(Int::I128(i128::MIN).sign_and_word(), (true, 1 << 127));
    assert_eq!(Int::U128(1 << 127).sign_and_word(), (false, 1 << 127));
    assert_eq!(
        Int::I64(i64::MAX).sign_and_word(),
        (false, i64::MAX as u128)
    );
    // Same word, different sign: never equal.
    assert_ne!(Int::I128(i128::MIN), Int::I128(i128::MAX));
}

#[test]
fn a_decimal_mantissa_is_bounded_on_both_sides() {
    let ty = Logical::Decimal { scale: 0 };
    assert!(ty.admits(&Physical::Int(Int::I128(1 - (1 << 96)))));
    assert!(!ty.admits(&Physical::Int(Int::I128(-(1 << 96)))));
}

#[test]
fn logical_displays_its_type() {
    let logical = [
        (Logical::Undefined, "undefined"),
        (Logical::Date, "date"),
        (Logical::Timestamp(TimeUnit::Seconds), "timestamp(s)"),
        (Logical::Timestamp(TimeUnit::Millis), "timestamp(ms)"),
        (Logical::Timestamp(TimeUnit::Micros), "timestamp(us)"),
        (Logical::Timestamp(TimeUnit::Nanos), "timestamp(ns)"),
        (Logical::Decimal { scale: 4 }, "decimal(4)"),
        (Logical::Uuid, "uuid"),
        (
            Logical::from_wire(200, 9).expect("unknown"),
            "logical(200, 9)",
        ),
    ];
    for (v, s) in logical {
        assert_eq!(v.to_string(), s);
    }
}

#[test]
fn every_physical_value_names_its_kind_and_kinds_have_fixed_wire_bytes() {
    let pairs = [
        (Physical::Null, Kind::Null, 0),
        (Physical::Bool(true), Kind::Bool, 1),
        (Physical::Int(Int::I8(1)), Kind::Int, 2),
        (Physical::Float(Float::F32(1.0)), Kind::Float, 3),
        (Physical::Text("a"), Kind::Text, 4),
        (Physical::Bytes(&[1]), Kind::Bytes, 5),
    ];
    for (value, kind, wire) in pairs {
        assert_eq!(value.kind(), kind);
        assert_eq!(kind.to_wire(), wire, "{kind:?}");
    }
}
