use super::*;
use crate::plaintext::Encrypt;
use crate::plaintext::{EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink};
use crate::plaintext::{Int, Raw, Width};
use crate::seal::mock::{Mock, Remote};
use crate::{encrypt, encrypt_async};
use futures_executor::block_on;
use std::collections::{BTreeMap, HashMap};
use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

fn round_trip<T: Decrypt>(
    p: impl Encrypt,
) -> Result<T, DecryptError<DecodeError, crate::seal::mock::Refused>> {
    decrypt(&Mock, encrypt(p, &Mock, "ctx").expect("encrypts"), "ctx")
}

fn expected<T>(
    r: Result<T, DecryptError<DecodeError, crate::seal::mock::Refused>>,
) -> &'static str {
    match r {
        Err(DecryptError::Sink(DecodeError::Expected(what))) => what,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("decoded"),
    }
}

#[test]
fn scalars_round_trip() {
    assert_eq!(round_trip::<u32>(34u32).expect("u32"), 34);
    assert_eq!(round_trip::<i128>(-5i64).expect("i128"), -5);
    assert!(round_trip::<bool>(true).expect("bool"));
    assert_eq!(round_trip::<f64>(2.5f64).expect("f64"), 2.5);
    assert_eq!(round_trip::<f64>(2.5f32).expect("f64 from f32"), 2.5);
    assert_eq!(round_trip::<String>("Ada").expect("string"), "Ada");
    assert_eq!(round_trip::<Vec<u8>>(vec![1u8, 2]).expect("bytes"), [1, 2]);
    assert_eq!(round_trip::<[u8; 2]>(vec![1u8, 2]).expect("array"), [1, 2]);
    assert_eq!(
        round_trip::<Protected<String>>(Protected::new(String::from("pw")))
            .expect("protected")
            .risky_ref(),
        "pw"
    );
    assert_eq!(
        round_trip::<Protected<Vec<u8>>>(vec![9u8])
            .expect("protected")
            .risky_ref(),
        &[9]
    );
}

#[test]
fn integer_targets_read_the_value_not_the_width() {
    assert_eq!(round_trip::<u32>(34i8).expect("widens"), 34);
    assert_eq!(round_trip::<i8>(34u64).expect("narrows"), 34);
    assert_eq!(
        round_trip::<u128>(Raw(None, Physical::Int(Int::U128(u128::MAX)))).expect("u128"),
        u128::MAX
    );
    assert_eq!(expected(round_trip::<u32>(-1i8)), "u32");
    assert_eq!(expected(round_trip::<i8>(300u16)), "i8");
    assert_eq!(
        expected(round_trip::<i128>(Raw(
            None,
            Physical::Int(Int::U128(u128::MAX))
        ))),
        "i128"
    );
}

#[test]
fn the_wrong_kind_is_refused_by_name() {
    assert_eq!(expected(round_trip::<String>(34u32)), "string");
    assert_eq!(expected(round_trip::<u32>("34")), "u32");
    assert_eq!(expected(round_trip::<f32>(2.5f64)), "f32");
    assert_eq!(expected(round_trip::<bool>(vec![true])), "bool");
    assert_eq!(expected(round_trip::<Vec<u32>>(34u32)), "sequence");
    assert_eq!(expected(round_trip::<[u8; 4]>(vec![1u8, 2])), "byte array");
    // A logical type is not its physical value.
    assert_eq!(
        expected(round_trip::<i32>(Raw(
            Some(Logical::Date),
            Physical::Int(Int::I32(0))
        ))),
        "i32"
    );
}

#[test]
fn containers_round_trip() {
    assert_eq!(
        round_trip::<Vec<String>>(vec!["Ada", "Grace"]).expect("strings"),
        ["Ada", "Grace"]
    );
    assert_eq!(
        round_trip::<Vec<Vec<u32>>>(vec![vec![1u32, 2], vec![], vec![3]]).expect("nested"),
        [vec![1, 2], vec![], vec![3]]
    );
    assert_eq!(
        round_trip::<Vec<u32>>(Vec::<u32>::new()).expect("empty"),
        Vec::<u32>::new()
    );
}

/// A typed null as a host would describe it.
struct Null(FixedType);

impl Encrypt for Null {
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.typed_null(self.0)
    }
}

fn plain(width: Width) -> FixedType {
    FixedType::plain(width).expect("fixed")
}

#[test]
fn a_typed_null_reads_as_none_for_an_option_of_a_type_that_reads_its_values() {
    // Sealed by `Option<T>`'s own `None`, and read back by it.
    assert_eq!(round_trip::<Option<u32>>(None::<u32>).expect("u32"), None);
    assert_eq!(round_trip::<Option<i8>>(None::<i8>).expect("i8"), None);
    assert_eq!(round_trip::<Option<f32>>(None::<f32>).expect("f32"), None);
    assert_eq!(
        round_trip::<Option<Option<i64>>>(None::<i64>).expect("nested"),
        None
    );
    assert_eq!(
        round_trip::<Vec<Option<u16>>>(vec![None, Some(3u16)]).expect("elements"),
        [None, Some(3)]
    );
    // A widened field reads its old `None`s as it reads its old values.
    assert_eq!(round_trip::<Option<u64>>(None::<u32>).expect("wider"), None);
    assert_eq!(
        round_trip::<Option<i8>>(None::<u64>).expect("narrower"),
        None
    );
    assert_eq!(round_trip::<Option<f64>>(None::<f32>).expect("f64"), None);
}

#[test]
fn a_typed_null_of_a_type_the_target_does_not_read_is_the_wrong_kind() {
    let u32_null = || Null(plain(Width::U32));
    assert_eq!(expected(round_trip::<Option<f32>>(u32_null())), "f32");
    assert_eq!(expected(round_trip::<Option<String>>(u32_null())), "string");
    assert_eq!(expected(round_trip::<Option<Vec<u8>>>(u32_null())), "bytes");
    assert_eq!(
        expected(round_trip::<Option<Vec<u32>>>(u32_null())),
        "sequence"
    );
    assert_eq!(expected(round_trip::<Option<f32>>(None::<f64>)), "f32");
    assert_eq!(expected(round_trip::<Option<u32>>(None::<f32>)), "u32");
    // A logical type over the same int is not that int.
    let date = FixedType::new(Some(Logical::Date), Width::I32).expect("fixed");
    assert_eq!(expected(round_trip::<Option<i32>>(Null(date))), "i32");
}

#[test]
fn a_typed_null_is_not_a_value() {
    assert_eq!(expected(round_trip::<u32>(None::<u32>)), "u32");
    assert_eq!(expected(round_trip::<f64>(None::<f64>)), "f64");
    assert_eq!(expected(round_trip::<Vec<u32>>(None::<u32>)), "sequence");
    assert_eq!(
        expected(round_trip::<HashMap<String, u32>>(None::<u32>)),
        "map"
    );
    assert_eq!(expected(round_trip::<Protected<u32>>(None::<u32>)), "u32");
}

#[test]
fn the_plain_null_still_reads_as_none_for_any_option() {
    // What every writer sealed before typed nulls, and still seals for
    // a type with no fixed width.
    assert_eq!(
        round_trip::<Option<u32>>(Raw(None, Physical::Null)).expect("u32"),
        None
    );
    assert_eq!(
        round_trip::<Protected<Option<u32>>>(Raw(None, Physical::Null))
            .expect("protected")
            .risky_ref(),
        &None
    );
}

#[test]
fn a_protected_option_reads_its_typed_null() {
    assert_eq!(
        round_trip::<Protected<Option<u32>>>(None::<u32>)
            .expect("none")
            .risky_ref(),
        &None
    );
    assert_eq!(
        expected(round_trip::<Protected<Option<f32>>>(None::<u32>)),
        "f32"
    );
}

/// What every built-in source seals for `None`, its target reads back.
#[test]
fn every_target_reads_its_own_sources_none() {
    fn own<T: Encrypt + Decrypt>() {
        let ty = <T as Encrypt>::FIXED.expect("fixed width");
        assert!(<T as Decrypt>::reads_null(ty), "{ty:?}");
        assert!(<Option<T> as Decrypt>::reads_null(ty), "{ty:?}");
    }
    own::<i8>();
    own::<i16>();
    own::<i32>();
    own::<i64>();
    own::<i128>();
    own::<u16>();
    own::<u32>();
    own::<u64>();
    own::<u128>();
    own::<f32>();
    own::<f64>();
    // And a type with no fixed width reads none.
    assert!(!<String as Decrypt>::reads_null(plain(Width::U32)));
    assert!(!<Vec<u32> as Decrypt>::reads_null(plain(Width::U32)));
    assert!(!<bool as Decrypt>::reads_null(plain(Width::U8)));
    // `Option` and `Protected` read whatever their inner target reads.
    assert!(!<Option<String> as Decrypt>::reads_null(plain(Width::U32)));
    assert!(<Protected<u32> as Decrypt>::reads_null(plain(Width::U32)));
    assert!(!<Protected<String> as Decrypt>::reads_null(plain(
        Width::U32
    )));
}

#[test]
fn option_reads_null_and_undefined_as_none() {
    assert_eq!(round_trip::<Option<u32>>(None::<u32>).expect("none"), None);
    assert_eq!(
        round_trip::<Option<u32>>(Some(7u32)).expect("some"),
        Some(7)
    );
    assert_eq!(
        round_trip::<Option<u32>>(Raw(Some(Logical::Undefined), Physical::Null))
            .expect("undefined"),
        None
    );
    assert_eq!(
        round_trip::<Option<Vec<u32>>>(Some(vec![1u32])).expect("some seq"),
        Some(vec![1])
    );
    assert_eq!(
        round_trip::<Vec<Option<u32>>>(vec![Some(1u32), None]).expect("options"),
        [Some(1), None]
    );
    assert_eq!(expected(round_trip::<Option<u32>>("x")), "u32");
}

#[test]
fn a_typed_target_works_through_an_async_cipher() {
    let remote = Remote::new(true);
    let sealed = block_on(encrypt_async(vec![1u32, 2], &remote, ())).expect("encrypts");
    let out: Vec<u32> = block_on(decrypt_async(&remote, sealed, ())).expect("decrypts");
    assert_eq!(out, [1, 2]);
    assert_eq!(remote.calls(), 2);
}

#[test]
fn sync_and_async_decrypt_agree() {
    let mut value = BTreeMap::new();
    value.insert(String::from("a"), vec![Some(1u32), None]);
    value.insert(String::from("b"), vec![]);
    // The mock is deterministic, so both are the same ciphertext.
    let sealed = || encrypt(value.clone(), &Mock, "ctx").expect("encrypts");
    let sync: BTreeMap<String, Vec<Option<u32>>> = decrypt(&Mock, sealed(), "ctx").expect("sync");
    let remote = Remote::new(true);
    let async_: BTreeMap<String, Vec<Option<u32>>> =
        block_on(decrypt_async(&remote, sealed(), "ctx")).expect("async");
    assert_eq!(sync, async_);
    assert_eq!(sync, value);
}

#[test]
fn maps_round_trip() {
    let mut hash = HashMap::new();
    hash.insert(String::from("a"), 1u32);
    hash.insert(String::from("b"), 2u32);
    assert_eq!(
        round_trip::<HashMap<String, u32>>(hash.clone()).expect("hash"),
        hash
    );
    let mut tree = BTreeMap::new();
    tree.insert("xs", vec![String::from("Ada")]);
    tree.insert("ys", vec![]);
    let back = round_trip::<BTreeMap<String, Vec<String>>>(tree).expect("tree");
    assert_eq!(back["xs"], ["Ada"]);
    assert!(back["ys"].is_empty());
    assert!(
        round_trip::<HashMap<String, u32>>(HashMap::<String, u32>::new())
            .expect("empty")
            .is_empty()
    );
    assert_eq!(
        expected(round_trip::<HashMap<String, u32>>(vec![1u32])),
        "map"
    );
    assert_eq!(expected(round_trip::<BTreeMap<String, u32>>(1u32)), "map");
    // A map's value of the wrong kind is refused by the value's name.
    let mut bad = BTreeMap::new();
    bad.insert("a", "x");
    assert_eq!(expected(round_trip::<BTreeMap<String, u32>>(bad)), "u32");
}

#[test]
fn any_wipeable_scalar_reads_into_protected() {
    assert_eq!(
        *round_trip::<Protected<u64>>(34u64)
            .expect("u64")
            .risky_ref(),
        34
    );
    assert_eq!(
        round_trip::<Protected<[u8; 32]>>([7u8; 32])
            .expect("array")
            .risky_ref(),
        &[7; 32]
    );
    assert_eq!(
        expected(round_trip::<Protected<[u8; 4]>>(vec![1u8, 2])),
        "byte array"
    );
    assert_eq!(expected(round_trip::<Protected<u64>>("x")), "u64");
}

#[test]
fn a_scalar_target_refuses_a_map_and_a_passthrough() {
    let mut map = BTreeMap::new();
    map.insert("a", 1u32);
    assert_eq!(expected(round_trip::<u32>(map)), "u32");

    // A passthrough is unauthenticated, so it must never stand in for a
    // sealed leaf.
    #[derive(Clone)]
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            seq.element()?.passthrough(&7u16)?;
            8u16.visit(seq.element()?)?;
            seq.end()
        }
    }
    assert_eq!(expected(round_trip::<Vec<u16>>(Clear)), "u16");
    assert_eq!(expected(round_trip::<Vec<Option<u16>>>(Clear)), "u16");
}

#[test]
fn nested_maps_are_handed_up_to_their_container() {
    let mut row = BTreeMap::new();
    row.insert(String::from("a"), 1u32);
    let rows = vec![row.clone(), row.clone()];
    assert_eq!(
        round_trip::<Vec<BTreeMap<String, u32>>>(rows.clone()).expect("decodes"),
        rows
    );
    assert_eq!(
        round_trip::<Option<BTreeMap<String, u32>>>(Some(row.clone())).expect("decodes"),
        Some(row)
    );
}

#[test]
fn a_list_target_refuses_a_passthrough() {
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.passthrough(&vec![1u16])
        }
    }
    assert_eq!(expected(round_trip::<Vec<u16>>(Clear)), "sequence");
}

#[test]
fn f32_reads_only_an_f32() {
    assert_eq!(round_trip::<f32>(1.5f32).expect("decodes"), 1.5);
    assert_eq!(expected(round_trip::<f32>(1.5f64)), "f32");
}

/// `Clear` only accepts a passthrough, and decodes it through the
/// target's own sink.
#[test]
fn clear_decodes_a_passthrough_and_nothing_else() {
    let mut held = None;
    Clear::<Vec<u16>, _>::new(Slot(&mut held))
        .passthrough(&vec![1u16, 2])
        .expect("decodes");
    assert_eq!(held, Some(vec![1, 2]));
    let refused = |r: Result<(), DecodeError>| {
        assert!(matches!(r, Err(DecodeError::Expected("passthrough"))))
    };
    let mut held: Option<u16> = None;
    refused(Clear::<u16, _>::new(Slot(&mut held)).scalar(None, Physical::Null));
    refused(Clear::<u16, _>::new(Slot(&mut held)).typed_null(plain(Width::U16)));
    refused(Clear::<u16, _>::new(Slot(&mut held)).seq(None).map(|_| ()));
    refused(Clear::<u16, _>::new(Slot(&mut held)).map(None).map(|_| ()));
    assert!(matches!(
        Clear::<u16, _>::new(Slot(&mut held)).passthrough(&"x"),
        Err(DecodeError::Expected("u16"))
    ));
}

/// A newtype's conversion can refuse a value, and the refusal comes
/// out as the sink's error wherever it happens: on a scalar, or at the
/// end of a container.
#[test]
fn a_wrap_can_refuse_what_it_is_handed() {
    struct AtMostTwo;
    impl Rewrap<Vec<u16>> for AtMostTwo {
        type Output = Vec<u16>;
        fn rewrap(v: Vec<u16>) -> Result<Vec<u16>, DecodeError> {
            (v.len() <= 2)
                .then_some(v)
                .ok_or(DecodeError::Expected("at most two"))
        }
    }
    struct Even;
    impl Rewrap<u16> for Even {
        type Output = u16;
        fn rewrap(v: u16) -> Result<u16, DecodeError> {
            v.is_multiple_of(2)
                .then_some(v)
                .ok_or(DecodeError::Expected("even"))
        }
    }
    let short = vec![1u16, 2].visit(Wrapped::<_, AtMostTwo>::new(Vec::<u16>::sink()));
    assert_eq!(short.expect("two"), [1, 2]);
    let long = vec![1u16, 2, 3].visit(Wrapped::<_, AtMostTwo>::new(Vec::<u16>::sink()));
    assert!(matches!(long, Err(DecodeError::Expected("at most two"))));
    assert_eq!(
        4u16.visit(Wrapped::<_, Even>::new(u16::sink()))
            .expect("even"),
        4
    );
    assert!(matches!(
        5u16.visit(Wrapped::<_, Even>::new(u16::sink())),
        Err(DecodeError::Expected("even"))
    ));
    assert!(matches!(
        DecodeError::unknown_key("k"),
        DecodeError::UnknownKey(k) if k == "k"
    ));
    assert!(matches!(
        DecodeError::duplicate_key("k"),
        DecodeError::DuplicateKey(k) if k == "k"
    ));
}

#[test]
fn a_slot_holds_what_is_put() {
    let mut held = None;
    Slot(&mut held).put(3u8);
    assert_eq!(held, Some(3));
}

#[test]
fn some_none_reads_back_as_none() {
    assert_eq!(
        round_trip::<Option<Option<u32>>>(Some(None::<u32>)).expect("decodes"),
        None
    );
    assert_eq!(
        round_trip::<Option<Option<u32>>>(Some(Some(1u32))).expect("decodes"),
        Some(Some(1))
    );
}

#[test]
fn decode_errors_are_std_errors() {
    let e: Box<dyn core::error::Error> = Box::new(DecodeError::Expected("u32"));
    assert_eq!(e.to_string(), "expected u32");
    assert!(core::error::Error::source(&DecodeError::Expected("u32")).is_none());
    let source = DecodeError::Source(SourceError::new(core::fmt::Error));
    assert!(core::error::Error::source(&source).is_some());
}

#[cfg(feature = "jiff")]
#[test]
fn jiff_targets_accept_any_unit() {
    use crate::plaintext::TimeUnit;
    use ::jiff::{civil::Date, Timestamp};
    let date = Date::constant(2024, 2, 29);
    assert_eq!(round_trip::<Date>(date).expect("date"), date);
    let ts = Timestamp::new(1_700_000_000, 123_456_789).expect("ts");
    assert_eq!(round_trip::<Timestamp>(ts).expect("ts"), ts);
    // A JavaScript `Date` is milliseconds.
    let js = Raw(
        Some(Logical::Timestamp(TimeUnit::Millis)),
        Physical::Int(Int::I64(1_700_000_000_123)),
    );
    assert_eq!(
        round_trip::<Timestamp>(js).expect("ms"),
        Timestamp::new(1_700_000_000, 123_000_000).expect("ts")
    );
    assert_eq!(expected(round_trip::<Date>(0i32)), "date");
}

/// The wire's range is jiff's, so a jiff target opens the values at
/// both ends of it.
#[cfg(feature = "jiff")]
#[test]
fn jiff_targets_open_both_ends_of_the_wire_range() {
    use crate::plaintext::kinds::{
        MAX_DATE_DAYS, MAX_TIMESTAMP_NANOS, MIN_DATE_DAYS, MIN_TIMESTAMP_NANOS,
    };
    use crate::plaintext::TimeUnit;
    use ::jiff::{civil::Date, Timestamp};
    for (days, date) in [(MIN_DATE_DAYS, Date::MIN), (MAX_DATE_DAYS, Date::MAX)] {
        let raw = Raw(Some(Logical::Date), Physical::Int(Int::I32(days)));
        assert_eq!(round_trip::<Date>(raw).expect("date"), date);
    }
    for (nanos, instant) in [
        (MIN_TIMESTAMP_NANOS, Timestamp::MIN),
        (MAX_TIMESTAMP_NANOS, Timestamp::MAX),
    ] {
        let raw = Raw(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(nanos)),
        );
        assert_eq!(round_trip::<Timestamp>(raw).expect("timestamp"), instant);
    }
}

#[cfg(feature = "rust_decimal")]
#[test]
fn decimal_round_trips_with_its_scale() {
    let d: rust_decimal::Decimal = "1.50".parse().expect("decimal");
    let back = round_trip::<rust_decimal::Decimal>(d).expect("decimal");
    assert_eq!(back, d);
    assert_eq!(back.scale(), 2);
    assert_eq!(
        expected(round_trip::<rust_decimal::Decimal>(150u32)),
        "decimal"
    );
}

#[cfg(feature = "uuid")]
#[test]
fn uuid_round_trips() {
    let id = uuid::Uuid::from_bytes([5; 16]);
    assert_eq!(round_trip::<uuid::Uuid>(id).expect("uuid"), id);
    assert_eq!(expected(round_trip::<uuid::Uuid>(vec![5u8; 16])), "uuid");
}

#[test]
fn a_map_target_refuses_a_passthrough() {
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = BTreeMap::new();
            map.insert("a", 1u16);
            sink.passthrough(&map)
        }
    }
    assert_eq!(expected(round_trip::<HashMap<String, u16>>(Clear)), "map");
    assert_eq!(expected(round_trip::<BTreeMap<String, u16>>(Clear)), "map");
}

#[test]
fn byte_targets_refuse_a_uuid_leaf() {
    let uuid = || Raw(Some(Logical::Uuid), Physical::Bytes(&[5; 16]));
    assert_eq!(expected(round_trip::<Vec<u8>>(uuid())), "bytes");
    assert_eq!(expected(round_trip::<[u8; 16]>(uuid())), "byte array");
    assert_eq!(
        expected(round_trip::<Protected<[u8; 16]>>(uuid())),
        "byte array"
    );
}

#[cfg(feature = "jiff")]
#[test]
fn jiff_targets_refuse_the_other_logical_types() {
    use crate::plaintext::TimeUnit;
    use ::jiff::{civil::Date, Timestamp};
    let date = Date::constant(2024, 2, 29);
    let ts = Timestamp::new(1_700_000_000, 0).expect("ts");
    assert_eq!(expected(round_trip::<Timestamp>(date)), "timestamp");
    assert_eq!(
        expected(round_trip::<Timestamp>(1_700_000_000i64)),
        "timestamp"
    );
    assert_eq!(expected(round_trip::<Date>(ts)), "date");

    let instant = Timestamp::new(2, 0).expect("timestamp");
    for (unit, count) in [
        (TimeUnit::Seconds, 2),
        (TimeUnit::Millis, 2_000),
        (TimeUnit::Micros, 2_000_000),
        (TimeUnit::Nanos, 2_000_000_000),
    ] {
        let raw = Raw(
            Some(Logical::Timestamp(unit)),
            Physical::Int(Int::I64(count)),
        );
        assert_eq!(round_trip::<Timestamp>(raw).expect("unit"), instant);
    }
}

#[test]
fn a_wrong_aad_fails_before_the_target_is_checked() {
    let sealed = || encrypt(34u32, &Mock, "ctx").expect("encrypts");
    assert!(matches!(
        decrypt::<String, _, _>(&Mock, sealed(), "other"),
        Err(DecryptError::Cipher(_))
    ));
    assert!(matches!(
        decrypt::<Vec<u32>, _, _>(&Mock, sealed(), "other"),
        Err(DecryptError::Cipher(_))
    ));
    let remote = Remote::new(true);
    // With the right AAD the async path decrypts, so the next
    // assertion is about the AAD and nothing else.
    assert_eq!(
        block_on(decrypt_async::<u32, _, _>(&remote, sealed(), "ctx")).expect("decrypts"),
        34
    );
    assert!(matches!(
        block_on(decrypt_async::<String, _, _>(&remote, sealed(), "other")),
        Err(DecryptError::Cipher(_))
    ));
}

#[test]
fn a_null_is_refused_where_no_option_is_expected() {
    assert_eq!(expected(round_trip::<u32>(None::<u32>)), "u32");
    assert_eq!(expected(round_trip::<String>(None::<String>)), "string");
    assert_eq!(
        expected(round_trip::<Vec<u32>>(None::<Vec<u32>>)),
        "sequence"
    );
    assert_eq!(
        expected(round_trip::<Vec<u32>>(vec![Some(1u32), None])),
        "u32"
    );
    assert_eq!(
        expected(round_trip::<u32>(Raw(
            Some(Logical::Undefined),
            Physical::Null
        ))),
        "u32"
    );
}

#[test]
fn a_list_target_refuses_a_map() {
    let mut map = BTreeMap::new();
    map.insert("a", 1u32);
    assert_eq!(expected(round_trip::<Vec<u32>>(map)), "sequence");
}

#[test]
fn number_targets_refuse_the_other_number_kinds() {
    assert_eq!(expected(round_trip::<u32>(true)), "u32");
    assert_eq!(expected(round_trip::<i64>(1.0f64)), "i64");
    assert_eq!(expected(round_trip::<i64>(1.0f32)), "i64");
    assert_eq!(expected(round_trip::<f64>(1i64)), "f64");
    assert_eq!(expected(round_trip::<f32>(1u32)), "f32");
}

#[test]
fn integer_targets_accept_their_limits_and_nothing_past_them() {
    assert_eq!(round_trip::<i8>(i8::MIN).expect("i8"), i8::MIN);
    assert_eq!(round_trip::<i8>(127i32).expect("i8"), i8::MAX);
    assert_eq!(expected(round_trip::<i8>(-129i32)), "i8");
    assert_eq!(expected(round_trip::<i8>(128i32)), "i8");
    assert_eq!(round_trip::<u64>(u64::MAX).expect("u64"), u64::MAX);
    assert_eq!(expected(round_trip::<u64>(u128::from(u64::MAX) + 1)), "u64");
    assert_eq!(round_trip::<u128>(u128::MAX).expect("u128"), u128::MAX);
    assert_eq!(expected(round_trip::<u128>(-1i8)), "u128");
    assert_eq!(round_trip::<i128>(i128::MIN).expect("i128"), i128::MIN);
    assert_eq!(expected(round_trip::<i128>(u128::MAX)), "i128");
}

#[test]
fn a_source_error_displays_its_message() {
    assert_eq!(
        DecodeError::Source(SourceError::msg("getter threw")).to_string(),
        "source failed: getter threw"
    );
    assert_eq!(DecodeError::Expected("u32").to_string(), "expected u32");
}

#[test]
fn protected_containers_round_trip() {
    let ints = round_trip::<Protected<Vec<u32>>>(vec![1u32, 2, 3]).expect("decrypts");
    assert_eq!(ints.risky_ref(), &[1, 2, 3]);
    let some = round_trip::<Protected<Option<String>>>(Some("pw")).expect("decrypts");
    assert_eq!(some.risky_ref().as_deref(), Some("pw"));
    let none = round_trip::<Protected<Option<String>>>(None::<&str>).expect("decrypts");
    assert_eq!(none.risky_ref(), &None);
    let undefined =
        round_trip::<Protected<Option<u32>>>(Raw(Some(Logical::Undefined), Physical::Null))
            .expect("decrypts");
    assert_eq!(undefined.risky_ref(), &None);
    // Nested to any depth, containers inside options and the reverse.
    let nested =
        round_trip::<Protected<Vec<Vec<String>>>>(vec![vec!["a", "b"], vec![]]).expect("decrypts");
    assert_eq!(
        nested.risky_ref(),
        &[vec![String::from("a"), String::from("b")], vec![]]
    );
    let list = round_trip::<Protected<Option<Vec<u32>>>>(Some(vec![7u32])).expect("decrypts");
    assert_eq!(list.risky_ref(), &Some(vec![7]));
    let arrays = round_trip::<Protected<Vec<Option<[u8; 2]>>>>(vec![Some([1u8, 2]), None])
        .expect("decrypts");
    assert_eq!(arrays.risky_ref(), &[Some([1, 2]), None]);
    // `Vec<u8>` is still the byte leaf, not a sequence of `u8`.
    let bytes = round_trip::<Protected<Vec<u8>>>(vec![9u8, 8]).expect("decrypts");
    assert_eq!(bytes.risky_ref(), &[9, 8]);
}

#[test]
fn protected_containers_refuse_what_their_bare_forms_refuse() {
    let mut map = BTreeMap::new();
    map.insert("a", 1u32);
    assert_eq!(expected(round_trip::<Protected<Vec<u32>>>(map)), "sequence");
    assert_eq!(
        expected(round_trip::<Protected<Vec<u32>>>(1u32)),
        "sequence"
    );
    assert_eq!(
        expected(round_trip::<Protected<Vec<u32>>>(vec!["x"])),
        "u32"
    );
    assert_eq!(expected(round_trip::<Protected<Option<u32>>>("x")), "u32");
    assert_eq!(
        expected(round_trip::<Protected<Option<Vec<u32>>>>(1u32)),
        "sequence"
    );
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.passthrough(&vec![1u32])
        }
    }
    assert_eq!(
        expected(round_trip::<Protected<Vec<u32>>>(Clear)),
        "sequence"
    );
    assert_eq!(expected(round_trip::<Protected<Option<u32>>>(Clear)), "u32");
    assert_eq!(expected(round_trip::<Protected<u32>>(Clear)), "u32");
    assert_eq!(expected(round_trip::<Protected<u32>>(vec![1u32])), "u32");
    let mut map = BTreeMap::new();
    map.insert("a", 1u32);
    assert_eq!(expected(round_trip::<Protected<u32>>(map)), "u32");
}

std::thread_local! {
    static WIPES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A scalar target that counts its wipes.
struct Wiped(u32);

impl Zeroize for Wiped {
    fn zeroize(&mut self) {
        self.0 = 0;
        WIPES.with(|w| w.set(w.get() + 1));
    }
}

impl FromScalar for Wiped {
    const EXPECTED: &'static str = "wiped";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        u32::from_scalar(ty, v).map(Wiped)
    }
}

#[test]
fn a_protected_list_that_fails_part_way_wipes_what_it_decoded() {
    let source = vec![
        Raw(None, Physical::Int(Int::U32(1))),
        Raw(None, Physical::Int(Int::U32(2))),
        Raw(None, Physical::Text("x")),
    ];
    WIPES.with(|w| w.set(0));
    let result = round_trip::<Protected<Vec<Wiped>>>(source);
    assert_eq!(expected(result), "wiped");
    assert_eq!(WIPES.with(|w| w.get()), 2);
}

/// A sequence that does not say how long it is.
struct Unsized(u32);

impl Encrypt for Unsized {
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut seq = sink.seq(None)?;
        for i in 0..self.0 {
            i.visit(seq.element()?)?;
        }
        seq.end()
    }
}

#[test]
fn a_protected_list_grows_by_doubling_into_a_fresh_buffer() {
    let decode = |n| {
        Unsized(n)
            .visit(<Protected<Vec<u32>> as Decrypt>::sink())
            .expect("decodes")
    };
    let five = decode(5);
    assert_eq!(five.risky_ref(), &[0, 1, 2, 3, 4]);
    assert_eq!(five.risky_ref().capacity(), 8);
    let nine = decode(9);
    assert_eq!(nine.risky_ref(), &(0..9).collect::<Vec<_>>());
    assert_eq!(nine.risky_ref().capacity(), 16);
}

/// A struct target written by hand, as `#[derive(Decrypt)]` will write
/// one: a map with one field, opted into `Protected` through `Wrap`.
#[derive(Debug, PartialEq)]
struct Point {
    x: u32,
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
    }
}

struct PointSink;
struct PointFields(Option<u32>);

impl Sink for PointSink {
    type Ok = Point;
    type Error = DecodeError;
    type Seq = Never<Point>;
    type Map = PointFields;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<Point, DecodeError> {
        Err(DecodeError::Expected("point"))
    }

    fn typed_null(self, _: FixedType) -> Result<Point, DecodeError> {
        Err(DecodeError::Expected("point"))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<Point>, DecodeError> {
        Err(DecodeError::Expected("point"))
    }

    fn map(self, _: Option<usize>) -> Result<PointFields, DecodeError> {
        Ok(PointFields(None))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Point, DecodeError> {
        Err(DecodeError::Expected("point"))
    }
}

impl MapSink for PointFields {
    type Ok = Point;
    type Error = DecodeError;
    type Entry<'s> = Forward<u32, Slot<'s, u32>>;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        match key {
            "x" => Ok(Forward(u32::sink(), Slot(&mut self.0))),
            _ => Err(DecodeError::Expected("point")),
        }
    }

    fn end(self) -> Result<Point, DecodeError> {
        self.0
            .map(|x| Point { x })
            .ok_or(DecodeError::Expected("point"))
    }
}

impl Decrypt for Point {
    type Sink = PointSink;
    fn sink() -> PointSink {
        PointSink
    }
}

impl DecryptProtected for Point {
    type ProtectedSink = Wrap<PointSink>;
    fn protected_sink() -> Wrap<PointSink> {
        Wrap(PointSink)
    }
}

#[test]
fn a_struct_target_opts_into_protected_through_wrap() {
    let point = || {
        let mut map = BTreeMap::new();
        map.insert("x", 3u32);
        map
    };
    let p = round_trip::<Protected<Point>>(point()).expect("decrypts");
    assert_eq!(p.risky_ref(), &Point { x: 3 });
    let some = round_trip::<Protected<Option<Point>>>(Some(point())).expect("decrypts");
    assert_eq!(some.risky_ref(), &Some(Point { x: 3 }));
    let list = round_trip::<Protected<Vec<Point>>>(vec![point()]).expect("decrypts");
    assert_eq!(list.risky_ref(), &[Point { x: 3 }]);
    assert_eq!(expected(round_trip::<Protected<Point>>(1u32)), "point");
    assert_eq!(
        expected(round_trip::<Protected<Point>>(vec![1u32])),
        "point"
    );
    let mut extra = point();
    extra.insert("y", 4u32);
    assert_eq!(expected(round_trip::<Protected<Point>>(extra)), "point");
}

#[test]
fn wrap_moves_any_sink_result_into_protected() {
    let n = Wrap(u32::sink())
        .scalar(None, Physical::Int(Int::U32(5)))
        .expect("decodes");
    assert_eq!(n.risky_ref(), &5);
    assert!(matches!(
        Wrap(u32::sink()).passthrough(&5u32),
        Err(DecodeError::Expected("u32"))
    ));
    let list = vec![1u32, 2]
        .visit(Wrap(<Vec<u32>>::sink()))
        .expect("decodes");
    assert_eq!(list.risky_ref(), &[1, 2]);
}
