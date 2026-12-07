use super::*;
use crate::dynamic::test_frame::Tree;
use crate::index::{MatchOptions, Tokenizer};
use recipher_aead::plaintext::{ParseValueKindError, Raw, TimeUnit};

#[test]
fn kind_names_parse_back_exactly() {
    let names: Vec<&str> = ValueKind::ALL.iter().map(|kind| kind.name()).collect();
    assert_eq!(
        names,
        [
            "bool",
            "int8",
            "int16",
            "int32",
            "int64",
            "int128",
            "uint8",
            "uint16",
            "uint32",
            "uint64",
            "uint128",
            "float32",
            "float64",
            "decimal",
            "date",
            "timestamp",
            "string",
            "bytes",
            "array",
            "object",
            "uuid",
            "json"
        ],
        "the frozen names"
    );
    for kind in ValueKind::ALL {
        assert_eq!(kind.name().parse::<ValueKind>(), Ok(kind));
        assert_eq!(kind.to_string(), kind.name());
    }
    assert_eq!("UInt64".parse::<ValueKind>(), Err(ParseValueKindError));
    assert_eq!("null".parse::<ValueKind>(), Err(ParseValueKindError));
}

// Beside the frozen names (above), these test the two rules this crate
// adds over the vocabulary.

/// A scalar as the engine holds it: its frame.
fn scalar(ty: Option<Logical>, value: Physical<'_>) -> OwnedFrame {
    OwnedFrame::of(Raw(ty, value)).expect("in the value model")
}

fn int(int: Int) -> OwnedFrame {
    scalar(None, Physical::Int(int))
}

fn tree(value: Tree) -> OwnedFrame {
    OwnedFrame::of(&value).expect("in the value model")
}

/// One value of every kind.
fn sample(kind: ValueKind) -> OwnedFrame {
    match kind {
        ValueKind::Bool => tree(Tree::Bool(true)),
        ValueKind::Int8 => int(Int::I8(-1)),
        ValueKind::Int16 => int(Int::I16(-2)),
        ValueKind::Int32 => tree(Tree::Int32(-3)),
        ValueKind::Int64 => tree(Tree::Int64(-4)),
        ValueKind::Int128 => int(Int::I128(i128::MIN)),
        ValueKind::UInt8 => int(Int::U8(32)),
        ValueKind::UInt16 => int(Int::U16(33)),
        ValueKind::UInt32 => tree(Tree::UInt32(34)),
        ValueKind::UInt64 => tree(Tree::UInt64(35)),
        ValueKind::UInt128 => int(Int::U128(u128::MAX)),
        ValueKind::Float32 => tree(Tree::Float32(1.5)),
        ValueKind::Float64 => tree(Tree::Float64(2.5)),
        ValueKind::Decimal => scalar(
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I64(150)),
        ),
        ValueKind::Date => scalar(Some(Logical::Date), Physical::Int(Int::I32(19_782))),
        ValueKind::Timestamp => scalar(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(1_760_662_923_123_456_789)),
        ),
        ValueKind::String => tree(Tree::String("alice".into())),
        ValueKind::Bytes => tree(Tree::Bytes(b"ab".to_vec())),
        ValueKind::Array => tree(Tree::Array(vec![Tree::UInt32(1)])),
        ValueKind::Object => tree(Tree::Object(vec![("k".to_string(), Tree::UInt32(1))])),
        ValueKind::Uuid => scalar(Some(Logical::Uuid), Physical::Bytes(&[7; 16])),
        // A document crosses as its text: a value of kind string.
        ValueKind::Json => tree(Tree::String(r#"{"k": 1}"#.into())),
    }
}

/// Every kind whose values are of that kind: all but `json`, which a
/// field declares and a value never is (it crosses as text or bytes).
fn value_kinds() -> impl Iterator<Item = ValueKind> {
    ValueKind::ALL
        .into_iter()
        .filter(|kind| *kind != ValueKind::Json)
}

/// `json` admits no index (a document is indexed by the target that
/// stores it), holds text and bytes and nothing else, and reads either
/// as it is: the text is parsed where the document is sealed.
#[test]
fn json_holds_its_text_and_admits_no_index() {
    for index in indexes() {
        assert!(!admits(ValueKind::Json, &index), "{index}");
    }
    assert!(ValueKind::Json.holds(Some(ValueKind::String)));
    assert!(ValueKind::Json.holds(Some(ValueKind::Bytes)));
    for kind in value_kinds().filter(|k| !matches!(k, ValueKind::String | ValueKind::Bytes)) {
        assert!(!ValueKind::Json.holds(Some(kind)), "{kind}");
    }
    assert!(
        !ValueKind::Json.holds(None),
        "a frame null is not a document"
    );
    assert!(!ValueKind::String.holds(Some(ValueKind::Bytes)));
    for kind in value_kinds() {
        assert!(kind.holds(Some(kind)), "{kind}");
        assert!(!kind.holds(None), "{kind}");
    }
    let text = read_frame(ValueKind::Json, sample(ValueKind::Json)).expect("text");
    assert_eq!(text.frame().kind(), Some(ValueKind::String));
    let bytes = read_frame(ValueKind::Json, Tree::Bytes(b"[1]".to_vec())).expect("bytes");
    assert_eq!(bytes.frame().kind(), Some(ValueKind::Bytes));
    assert!(read_frame(ValueKind::Json, Tree::UInt32(1)).is_none());
    assert_eq!(
        ValueKind::Json.sealed_null(),
        None,
        "a document has no fixed width"
    );
}

fn indexes() -> [IndexSpec; 5] {
    [
        IndexSpec::Equality,
        IndexSpec::Match(MatchOptions::default()),
        IndexSpec::Ore,
        IndexSpec::Ope,
        IndexSpec::OreBlock,
    ]
}

/// `admits` is `IndexSpec::defines` stated over kinds: the two cannot
/// disagree about a value of any kind, and a composite admits nothing.
/// Bytes have no order term, so a plan refuses an order index on them
/// with `index_not_admitted`.
#[test]
fn admits_agrees_with_defines_for_every_kind() {
    for kind in value_kinds() {
        for index in indexes() {
            let order = matches!(index, IndexSpec::Ore | IndexSpec::Ope | IndexSpec::OreBlock);
            if kind == ValueKind::Bytes && order {
                assert_eq!(
                    not_admitted(kind, &index),
                    Some(Reason::IndexNotAdmitted),
                    "bytes and {index}"
                );
            }
            assert_eq!(
                admits(kind, &index),
                index.defines(sample(kind)),
                "{kind} and {index}"
            );
        }
    }
    // Spelled out, so the table reads without the cross-check.
    assert!(admits(ValueKind::UInt64, &IndexSpec::Equality));
    assert!(admits(ValueKind::Float64, &IndexSpec::Equality));
    assert!(admits(ValueKind::Bytes, &IndexSpec::Equality));
    assert!(!admits(ValueKind::Bool, &IndexSpec::Equality));
    assert!(admits(
        ValueKind::String,
        &IndexSpec::Match(MatchOptions::default())
    ));
    assert!(!admits(
        ValueKind::Bytes,
        &IndexSpec::Match(MatchOptions::default())
    ));
    assert!(admits(ValueKind::Float64, &IndexSpec::Ore));
    assert!(admits(ValueKind::String, &IndexSpec::Ope));
    assert!(!admits(ValueKind::Bool, &IndexSpec::Ore));
    assert!(!admits(ValueKind::Bool, &IndexSpec::Ope));
    assert!(!admits(ValueKind::Object, &IndexSpec::Ope));
    assert!(!admits(ValueKind::Array, &IndexSpec::Ore));
    assert!(admits(ValueKind::Int32, &IndexSpec::OreBlock));
    assert!(admits(ValueKind::String, &IndexSpec::OreBlock));
    assert!(!admits(ValueKind::Bool, &IndexSpec::OreBlock));
}

/// Equality is vitaminc's table: a kind admits it exactly when
/// `recipher-normalize` gives the kind's values an equality domain.
#[test]
fn admits_equality_exactly_where_vitaminc_gives_a_domain() {
    for kind in value_kinds() {
        let has_domain = matches!(
            recipher_normalize::terms(sample(kind)).as_deref(),
            Ok([term]) if term.path.steps().is_empty()
        );
        assert_eq!(
            admits(kind, &IndexSpec::Equality),
            has_domain,
            "{kind} admits equality exactly when it has a domain"
        );
    }
}

/// A match index's options are not part of what it applies to: text
/// admits it under any options, and nothing else does.
#[test]
fn admits_ignores_match_options() {
    let wide = IndexSpec::Match(MatchOptions {
        tokenizer: Tokenizer::Standard,
        downcase: false,
        short_words: false,
        k: 6,
        m: 1024,
    });
    for kind in ValueKind::ALL {
        assert_eq!(
            admits(kind, &wide),
            kind == ValueKind::String,
            "{kind} admits a non-default match exactly when it is text"
        );
    }
}

/// The new kinds' rows, spelled out: equality on every one, order on
/// every integer width but 8 bits and on the decimal, date and
/// timestamp, match on none.
#[test]
fn admits_the_new_kinds_where_their_terms_exist() {
    let integers = [
        ValueKind::Int16,
        ValueKind::Int128,
        ValueKind::UInt16,
        ValueKind::UInt128,
    ];
    let logical = [ValueKind::Decimal, ValueKind::Date, ValueKind::Timestamp];
    let matched = IndexSpec::Match(MatchOptions::default());
    for kind in integers {
        assert!(admits(kind, &IndexSpec::Equality), "{kind} equality");
        assert!(admits(kind, &IndexSpec::Ore), "{kind} ore");
        assert!(admits(kind, &IndexSpec::Ope), "{kind} ope");
        assert!(admits(kind, &IndexSpec::OreBlock), "{kind} ore_block");
        assert!(!admits(kind, &matched), "{kind} match");
    }
    // An 8-bit integer keeps its equality term and, like a boolean,
    // has no order term: 256 values are too few to rank.
    for kind in [ValueKind::Int8, ValueKind::UInt8] {
        assert!(admits(kind, &IndexSpec::Equality), "{kind} equality");
        assert!(!admits(kind, &IndexSpec::Ore), "{kind} ore");
        assert!(!admits(kind, &IndexSpec::Ope), "{kind} ope");
        assert!(!admits(kind, &matched), "{kind} match");
        assert_eq!(
            not_admitted(kind, &IndexSpec::Ore),
            Some(Reason::IndexNotAdmitted),
            "{kind} ore is refused as a boolean's is, not as pending"
        );
    }
    for kind in logical {
        assert!(admits(kind, &IndexSpec::Equality), "{kind} equality");
        assert!(admits(kind, &IndexSpec::Ore), "{kind} ore");
        assert!(admits(kind, &IndexSpec::Ope), "{kind} ope");
        assert!(admits(kind, &IndexSpec::OreBlock), "{kind} ore_block");
        assert!(!admits(kind, &matched), "{kind} match");
    }
}

/// A UUID admits equality, which `recipher-normalize` gives a domain of
/// its own, distinct from the same sixteen bytes as bytes. It admits no
/// order index, which no ordering operator would use, and no match.
#[test]
fn a_uuid_admits_equality_alone() {
    assert!(admits(ValueKind::Uuid, &IndexSpec::Equality));
    for index in [IndexSpec::Ore, IndexSpec::Ope, IndexSpec::OreBlock] {
        assert!(!admits(ValueKind::Uuid, &index), "uuid and {index}");
        assert_eq!(
            not_admitted(ValueKind::Uuid, &index),
            Some(Reason::IndexNotAdmitted),
            "uuid and {index}"
        );
    }
    assert!(!admits(
        ValueKind::Uuid,
        &IndexSpec::Match(MatchOptions::default())
    ));
    let uuid = sample(ValueKind::Uuid);
    assert_eq!(uuid.frame().kind(), Some(ValueKind::Uuid));
    assert!(IndexSpec::Equality.defines(&uuid));
    assert!(!IndexSpec::Ore.defines(&uuid));
    assert!(!ValueKind::Bytes.holds(uuid.frame().kind()));
    // Sixteen bytes are bytes, not a UUID: read as a UUID they are
    // refused, since nothing converts to one.
    assert!(read_frame(ValueKind::Uuid, Tree::Bytes(vec![7; 16])).is_none());
    assert!(reads_as(ValueKind::Uuid, &uuid, sample(ValueKind::Uuid)));
}

/// `not_admitted` is `admits` with a reason: none for an admitted pair,
/// and one reason for every refusal.
#[test]
fn not_admitted_is_admits_with_a_reason() {
    for kind in ValueKind::ALL {
        for index in indexes() {
            let reason = not_admitted(kind, &index);
            assert_eq!(reason.is_none(), admits(kind, &index), "{kind} and {index}");
            if reason.is_some() {
                assert_eq!(reason, Some(Reason::IndexNotAdmitted), "{kind} and {index}");
            }
        }
    }
    assert_eq!(
        not_admitted(ValueKind::Bool, &IndexSpec::Ope),
        Some(Reason::IndexNotAdmitted)
    );
    assert_eq!(
        not_admitted(ValueKind::Date, &IndexSpec::Match(MatchOptions::default())),
        Some(Reason::IndexNotAdmitted)
    );
    for kind in [ValueKind::Decimal, ValueKind::Date, ValueKind::Timestamp] {
        for index in [IndexSpec::Ore, IndexSpec::Ope, IndexSpec::OreBlock] {
            assert_eq!(not_admitted(kind, &index), None, "{kind} and {index}");
        }
    }
    for index in [IndexSpec::Ore, IndexSpec::Ope, IndexSpec::OreBlock] {
        assert_eq!(
            not_admitted(ValueKind::Int8, &index),
            Some(Reason::IndexNotAdmitted),
            "an 8-bit integer is refused {index} as a boolean is"
        );
    }
}

/// Every integer width is a source and a target: a value in range
/// converts exactly, one outside it is refused.
#[test]
fn read_converts_between_every_integer_width() {
    assert!(reads_as(
        ValueKind::Int8,
        Tree::Int64(-128),
        int(Int::I8(-128))
    ));
    assert!(read_frame(ValueKind::Int8, Tree::Int64(128)).is_none());
    assert!(reads_as(
        ValueKind::Int16,
        int(Int::U8(200)),
        int(Int::I16(200))
    ));
    assert!(read_frame(ValueKind::Int16, Tree::Int32(40_000)).is_none());
    assert!(reads_as(
        ValueKind::UInt8,
        int(Int::I16(255)),
        int(Int::U8(255))
    ));
    assert!(read_frame(ValueKind::UInt8, int(Int::I8(-1))).is_none());
    assert!(reads_as(
        ValueKind::UInt16,
        int(Int::U128(65_535)),
        int(Int::U16(65_535))
    ));
    assert!(read_frame(ValueKind::UInt16, Tree::UInt32(65_536)).is_none());
    assert!(reads_as(
        ValueKind::Int128,
        Tree::UInt64(u64::MAX),
        int(Int::I128(u64::MAX.into()))
    ));
    assert!(reads_as(
        ValueKind::Int128,
        int(Int::U128(i128::MAX as u128)),
        int(Int::I128(i128::MAX))
    ));
    // A `u128` above `i128::MAX` is no `i128`, nor any narrower width.
    assert!(read_frame(ValueKind::Int128, int(Int::U128(u128::MAX))).is_none());
    assert!(read_frame(ValueKind::UInt64, int(Int::U128(u128::MAX))).is_none());
    assert!(reads_as(
        ValueKind::UInt128,
        int(Int::I8(7)),
        int(Int::U128(7))
    ));
    assert!(read_frame(ValueKind::UInt128, int(Int::I128(-1))).is_none());
    assert!(reads_as(
        ValueKind::Int64,
        int(Int::I128(-5)),
        int(Int::I64(-5))
    ));
    assert!(reads_as(
        ValueKind::UInt32,
        int(Int::U16(9)),
        int(Int::U32(9))
    ));
    assert!(reads_as(
        ValueKind::Int32,
        int(Int::I8(-9)),
        int(Int::I32(-9))
    ));
}

/// The 128-bit edges. A float at either edge is past the range in which
/// a float holds every integer, so no 128-bit kind reads it, though the
/// float is an integer of the kind exactly. An integer the float kind
/// would round is refused in the other direction too.
#[test]
fn read_refuses_a_number_past_the_128_bit_ranges() {
    let two_127 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0_f64;
    let two_128 = 340_282_366_920_938_463_463_374_607_431_768_211_456.0_f64;
    assert!(read_frame(ValueKind::Int128, Tree::Float64(two_127)).is_none());
    assert!(read_frame(ValueKind::Int128, Tree::Float64(-two_127)).is_none());
    assert!(read_frame(ValueKind::UInt128, Tree::Float64(two_128)).is_none());
    assert!(read_frame(ValueKind::UInt128, Tree::Float64(two_127)).is_none());
    assert!(read_frame(ValueKind::UInt128, Tree::Float64(-1.0)).is_none());
    assert!(read_frame(ValueKind::UInt128, Tree::Float64(0.5)).is_none());
    assert!(read_frame(ValueKind::UInt128, Tree::Float64(f64::NAN)).is_none());
    assert!(read_frame(ValueKind::Float64, int(Int::I128(i128::MAX))).is_none());
    assert!(read_frame(ValueKind::Float64, int(Int::U128(u128::MAX))).is_none());
    assert!(reads_as(
        ValueKind::Float64,
        int(Int::I128(i128::MIN)),
        tree(Tree::Float64(-two_127))
    ));
    assert!(reads_as(
        ValueKind::Float64,
        int(Int::U128(1 << 127)),
        tree(Tree::Float64(two_127))
    ));
    assert!(read_frame(ValueKind::Float32, int(Int::U128((1 << 24) + 1))).is_none());
}

/// An integer reads as a decimal at scale 0 when its magnitude fits 96
/// bits; a float never does. Nothing converts to a date or a
/// timestamp, and a decimal, date or timestamp converts to nothing.
#[test]
fn read_converts_an_integer_to_a_decimal_and_nothing_to_a_date() {
    let decimal = |mantissa: i128| {
        scalar(
            Some(Logical::Decimal { scale: 0 }),
            Physical::Int(Int::I128(mantissa)),
        )
    };
    assert!(reads_as(ValueKind::Decimal, Tree::Int64(-34), decimal(-34)));
    assert!(reads_as(ValueKind::Decimal, int(Int::U8(34)), decimal(34)));
    assert!(read_frame(ValueKind::Decimal, int(Int::I128(1 << 96))).is_none());
    assert!(read_frame(ValueKind::Decimal, int(Int::U128(u128::MAX))).is_none());
    assert!(read_frame(ValueKind::Decimal, Tree::Float64(1.0)).is_none());
    assert!(read_frame(ValueKind::Date, Tree::Int32(19_782)).is_none());
    assert!(read_frame(ValueKind::Timestamp, Tree::Int64(1)).is_none());
    for kind in [ValueKind::Decimal, ValueKind::Date, ValueKind::Timestamp] {
        for target in [ValueKind::Int128, ValueKind::Float64, ValueKind::String] {
            assert!(
                read_frame(target, sample(kind)).is_none(),
                "{kind} as {target}"
            );
        }
    }
}

/// `read`, with the frame it writes read back as a value tree to
/// compare.
fn read_ok(kind: ValueKind, value: Tree) -> Option<Tree> {
    let read = read(kind, value).ok()?;
    Some(Tree::from_frame(read.frame().as_bytes()).expect("a value"))
}

/// `read` from any source, as the frame it writes, for the kinds a
/// control-data tree cannot hold.
fn read_frame(kind: ValueKind, value: impl Encrypt) -> Option<OwnedFrame> {
    read(kind, value).ok()
}

/// Whether `read` gives exactly the frame of `want`.
fn reads_as(kind: ValueKind, value: impl Encrypt, want: OwnedFrame) -> bool {
    read_frame(kind, value).is_some_and(|read| read.frame().as_bytes() == want.frame().as_bytes())
}

#[test]
fn read_returns_a_value_of_the_kind_as_it_is() {
    for kind in value_kinds() {
        let read = read_frame(kind, sample(kind)).expect("its own kind");
        assert_eq!(read.frame().kind(), Some(kind));
        assert_eq!(
            read.frame().as_bytes(),
            sample(kind).frame().as_bytes(),
            "{kind} as it is"
        );
    }
    // Already of the kind: returned as it is, not converted, so a NaN
    // the host sent as the field's own float kind is not refused here.
    assert!(
        matches!(read_ok(ValueKind::Float32, Tree::Float32(f32::NAN)), Some(Tree::Float32(f)) if f.is_nan())
    );
    assert!(
        matches!(read_ok(ValueKind::Float64, Tree::Float64(f64::NAN)), Some(Tree::Float64(f)) if f.is_nan())
    );
}

#[test]
fn read_converts_an_exact_number_to_an_integer_kind() {
    // Every numeric variant is a source, each read into another width.
    assert!(matches!(
        read_ok(ValueKind::Int64, Tree::Int32(-5)),
        Some(Tree::Int64(-5))
    ));
    assert!(matches!(
        read_ok(ValueKind::Int32, Tree::UInt64(5)),
        Some(Tree::Int32(5))
    ));
    assert!(
        matches!(read_ok(ValueKind::Float64, Tree::Int32(-5)), Some(Tree::Float64(f)) if f == -5.0)
    );
    // A JavaScript number is a float.
    assert!(matches!(
        read_ok(ValueKind::UInt64, Tree::Float64(34.0)),
        Some(Tree::UInt64(34))
    ));
    assert!(matches!(
        read_ok(ValueKind::Int32, Tree::Float32(-2.0)),
        Some(Tree::Int32(-2))
    ));
    assert!(matches!(
        read_ok(ValueKind::Int64, Tree::UInt32(7)),
        Some(Tree::Int64(7))
    ));
    assert!(matches!(
        read_ok(ValueKind::UInt32, Tree::Int64(7)),
        Some(Tree::UInt32(7))
    ));
    assert!(matches!(
        read_ok(ValueKind::Int64, Tree::Float64(-0.0)),
        Some(Tree::Int64(0))
    ));
    assert!(matches!(
        read_ok(ValueKind::UInt64, Tree::Int64(i64::MAX)),
        Some(Tree::UInt64(v)) if v == i64::MAX as u64
    ));
    assert!(matches!(
        read_ok(ValueKind::Int32, Tree::Int64(i32::MIN.into())),
        Some(Tree::Int32(i32::MIN))
    ));
    assert!(matches!(
        read_ok(ValueKind::UInt32, Tree::UInt64(u32::MAX.into())),
        Some(Tree::UInt32(u32::MAX))
    ));
}

/// The integer kinds that hold every integer a float holds exactly.
const WIDE_INTEGER_KINDS: [ValueKind; 4] = [
    ValueKind::Int64,
    ValueKind::UInt64,
    ValueKind::Int128,
    ValueKind::UInt128,
];

/// 2^53 - 1: a float holds every integer exactly up to it.
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

mod given_a_float_at_the_edge_of_the_safe_range {
    use super::*;

    #[test]
    fn reads_the_last_safe_float_as_every_wide_integer_kind() {
        for kind in WIDE_INTEGER_KINDS {
            let want: i64 = 9_007_199_254_740_991;
            let read = read_ok(kind, Tree::Float64(MAX_SAFE));
            let held = match read {
                Some(Tree::Int64(v)) => Some(i128::from(v)),
                Some(Tree::UInt64(v)) => Some(i128::from(v)),
                Some(Tree::Int128(v)) => Some(v),
                Some(Tree::UInt128(v)) => i128::try_from(v).ok(),
                _ => None,
            };
            assert_eq!(
                held,
                Some(i128::from(want)),
                "2^53 - 1 should read as {kind} exactly"
            );
        }
    }

    #[test]
    fn reads_the_last_safe_negative_float_as_a_signed_kind() {
        assert!(
            matches!(
                read_ok(ValueKind::Int64, Tree::Float64(-MAX_SAFE)),
                Some(Tree::Int64(-9_007_199_254_740_991))
            ),
            "-(2^53 - 1) should read as int64 exactly"
        );
        assert!(
            matches!(
                read_ok(ValueKind::Int128, Tree::Float64(-MAX_SAFE)),
                Some(Tree::Int128(-9_007_199_254_740_991))
            ),
            "-(2^53 - 1) should read as int128 exactly"
        );
    }

    /// 2^53 is the float that JavaScript's `9007199254740993` rounds to.
    #[test]
    fn refuses_the_first_float_past_it_for_every_wide_integer_kind() {
        for kind in WIDE_INTEGER_KINDS {
            for float in [MAX_SAFE + 1.0, -(MAX_SAFE + 1.0), 1e17, -1e17] {
                assert!(
                    matches!(
                        read(kind, Tree::Float64(float)),
                        Err(Error::Source {
                            reason: Reason::FieldType,
                            ..
                        })
                    ),
                    "a float past the safe range should be refused as {kind}"
                );
            }
        }
    }

    /// The range is the range of an `f64`. A narrower float is widened
    /// first, and is held to the same rule.
    #[test]
    fn refuses_a_narrow_float_past_it() {
        assert!(
            read_ok(ValueKind::Int64, Tree::Float32(1e17)).is_none(),
            "a float32 past the safe range should be refused as int64"
        );
    }

    /// Zero is not negative, so the unsigned 128-bit kind reads it.
    #[test]
    fn reads_a_float_zero_as_the_unsigned_128_bit_kind() {
        for zero in [0.0, -0.0] {
            assert!(
                matches!(
                    read_ok(ValueKind::UInt128, Tree::Float64(zero)),
                    Some(Tree::UInt128(0))
                ),
                "a float zero should read as uint128"
            );
        }
    }

    /// An integer is exact at any size: the rule is for a float alone.
    #[test]
    fn reads_an_integer_past_it() {
        assert!(
            matches!(
                read_ok(ValueKind::UInt64, Tree::Int64(i64::MAX)),
                Some(Tree::UInt64(v)) if v == i64::MAX as u64
            ),
            "an integer past 2^53 should still read as uint64"
        );
    }
}

#[test]
fn read_refuses_an_inexact_or_out_of_range_integer() {
    let refused = [
        (ValueKind::UInt64, Tree::Float64(34.5)),
        (ValueKind::Int64, Tree::Float64(f64::NAN)),
        (ValueKind::Int64, Tree::Float64(f64::INFINITY)),
        (ValueKind::Int64, Tree::Float64(1e30)),
        (ValueKind::UInt64, Tree::Int64(-1)),
        (ValueKind::UInt32, Tree::UInt64(u64::from(u32::MAX) + 1)),
        (ValueKind::Int32, Tree::Int64(i64::from(i32::MAX) + 1)),
        (ValueKind::Int32, Tree::Int64(i64::from(i32::MIN) - 1)),
        (ValueKind::Int64, Tree::UInt64(u64::MAX)),
    ];
    for (at, (kind, value)) in refused.into_iter().enumerate() {
        assert!(
            matches!(read(kind, value), Err(Error::Source { .. })),
            "case {at}, as {kind}"
        );
    }
}

/// The first float past each integer range is refused, and the last
/// one inside it converts exactly. A float cast straight to the integer
/// type (`f as u32`) would saturate instead: a JavaScript 2^32 would
/// read as `u32::MAX` and derive a term for a different number.
#[test]
fn read_refuses_a_float_at_the_first_value_past_an_integer_range() {
    assert!(read_ok(ValueKind::Int32, Tree::Float64(2_147_483_648.0)).is_none());
    assert!(matches!(
        read_ok(ValueKind::Int32, Tree::Float64(-2_147_483_648.0)),
        Some(Tree::Int32(i32::MIN))
    ));
    assert!(read_ok(ValueKind::UInt32, Tree::Float64(4_294_967_296.0)).is_none());
    assert!(matches!(
        read_ok(ValueKind::UInt32, Tree::Float64(4_294_967_295.0)),
        Some(Tree::UInt32(u32::MAX))
    ));
}

#[test]
fn read_converts_an_exactly_representable_number_to_a_float_kind() {
    assert!(
        matches!(read_ok(ValueKind::Float64, Tree::Int64(34)), Some(Tree::Float64(f)) if f == 34.0)
    );
    assert!(
        matches!(read_ok(ValueKind::Float64, Tree::Float32(1.5)), Some(Tree::Float64(f)) if f == 1.5)
    );
    assert!(
        matches!(read_ok(ValueKind::Float32, Tree::Float64(1.5)), Some(Tree::Float32(f)) if f == 1.5)
    );
    assert!(
        matches!(read_ok(ValueKind::Float32, Tree::UInt32(16_777_216)), Some(Tree::Float32(f)) if f == 16_777_216.0)
    );
    assert!(matches!(
        read_ok(ValueKind::Float64, Tree::UInt64(1 << 53)),
        Some(Tree::Float64(f)) if f == 9_007_199_254_740_992.0
    ));
}

#[test]
fn read_refuses_a_number_a_float_kind_would_round() {
    let refused = [
        (ValueKind::Float64, Tree::UInt64((1 << 53) + 1)),
        (ValueKind::Float64, Tree::UInt64(u64::MAX)),
        (ValueKind::Float32, Tree::UInt32(16_777_217)),
        (ValueKind::Float32, Tree::Float64(0.1)),
    ];
    for (at, (kind, value)) in refused.into_iter().enumerate() {
        assert!(
            matches!(read(kind, value), Err(Error::Source { .. })),
            "case {at}, as {kind}"
        );
    }
}

/// A NaN converts in neither float direction: it equals nothing, so no
/// conversion of it is exact, and a query for one could match nothing.
#[test]
fn read_refuses_a_nan_in_both_float_directions() {
    assert!(matches!(
        read(ValueKind::Float32, Tree::Float64(f64::NAN)),
        Err(Error::Source { .. })
    ));
    assert!(matches!(
        read(ValueKind::Float64, Tree::Float32(f32::NAN)),
        Err(Error::Source { .. })
    ));
}

/// `undefined` is refused as every kind, `json` included, with a
/// reason of its own, and never read as a null.
#[test]
fn read_refuses_undefined_with_its_own_reason() {
    for kind in ValueKind::ALL {
        let error = read(kind, Tree::Undefined).expect_err("undefined");
        assert_eq!(error.reason(), Some(Reason::Undefined), "{kind}");
    }
    // A null is no `undefined`: it is refused as any other kind is.
    let error = read(ValueKind::Int32, Tree::Null).expect_err("null");
    assert_eq!(
        error.reason(),
        Some(Reason::FieldType),
        "a null is FieldType"
    );
}

/// A value already of the kind needs no conversion, and none is made:
/// the caller keeps the frame it has.
#[test]
fn convert_returns_nothing_for_a_value_of_the_kind() {
    for kind in value_kinds() {
        let value = sample(kind);
        assert!(matches!(convert(kind, value.frame()), Ok(None)), "{kind}");
    }
    let converted = convert(ValueKind::Int64, int(Int::I32(-4)).frame())
        .expect("exact")
        .expect("converted");
    assert_eq!(
        converted.frame(),
        tree(Tree::Int64(-4)).frame(),
        "an int32 -4 converts to the int64 -4"
    );
}

#[test]
fn read_never_converts_across_kinds() {
    let refused = [
        (ValueKind::UInt64, Tree::String("34".into())),
        (ValueKind::String, Tree::UInt64(34)),
        (ValueKind::Bool, Tree::UInt32(1)),
        (ValueKind::UInt32, Tree::Bool(true)),
        (ValueKind::Bytes, Tree::String("ab".into())),
        (ValueKind::String, Tree::Bytes(b"ab".to_vec())),
        (ValueKind::Array, Tree::Object(vec![])),
        (ValueKind::Object, Tree::Array(vec![])),
        (ValueKind::UInt32, Tree::Null),
        (ValueKind::Bool, Tree::Float64(1.0)),
    ];
    for (at, (kind, value)) in refused.into_iter().enumerate() {
        assert!(
            matches!(read(kind, value), Err(Error::Source { .. })),
            "case {at}, as {kind}"
        );
    }
}
