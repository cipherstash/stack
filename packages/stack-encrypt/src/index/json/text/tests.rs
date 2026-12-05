use super::*;
use serde_json::json;

#[test]
fn reads_every_kind_of_value() {
    let value = parse_text(
        br#"{"s": "x", "n": -3, "u": 18446744073709551615, "f": 1.5, "b": true, "z": null, "a": [1, {}]}"#,
    )
    .unwrap();
    assert_eq!(
        value,
        json!({"s": "x", "n": -3, "u": 18446744073709551615u64, "f": 1.5, "b": true, "z": null, "a": [1, {}]})
    );
    assert_eq!(parse_text(b" null ").unwrap(), Value::Null);
    assert_eq!(parse_text(b"\"text\"").unwrap(), json!("text"));
}

#[test]
fn the_64_bit_bounds_are_integers_and_one_past_is_refused() {
    assert_eq!(
        parse_text(b"-9223372036854775808").unwrap(),
        json!(i64::MIN)
    );
    assert_eq!(
        parse_text(b"18446744073709551615").unwrap(),
        json!(u64::MAX)
    );
    for text in [
        &b"-9223372036854775809"[..],
        b"18446744073709551616",
        br#"{"a": [1, 99999999999999999999]}"#,
    ] {
        assert_eq!(parse_text(text), Err(JsonTextError::IntegerRange));
    }
    // With a fraction or an exponent it is a float, by the documented
    // binary64 rule.
    assert_eq!(parse_text(b"1e20").unwrap(), json!(1e20));
    assert_eq!(
        parse_text(b"18446744073709551616.0").unwrap(),
        json!(1.8446744073709552e19)
    );
}

#[test]
fn a_long_number_inside_a_string_is_text_and_one_after_it_is_checked() {
    // Thirty digits: any suffix of them is out of range too, so a scan
    // that left the string early would refuse it.
    let text = br#"["123456789012345678901234567890", "\\", 99999999999999999999]"#;
    assert_eq!(parse_text(text), Err(JsonTextError::IntegerRange));
    assert_eq!(
        parse_text(br#"["123456789012345678901234567890", "\\"]"#).unwrap(),
        json!(["123456789012345678901234567890", "\\"])
    );
}

#[test]
fn an_unterminated_string_or_a_lone_sign_is_the_parsers_to_refuse() {
    for text in [&b"\"abc"[..], b"\"ab\\", b"-", b"[1-2]", b"--1"] {
        assert!(
            matches!(parse_text(text), Err(JsonTextError::Syntax { .. })),
            "{text:?}"
        );
    }
}

#[test]
fn a_number_inside_a_string_is_text() {
    assert_eq!(
        parse_text(br#"{"k": "99999999999999999999", "e": "a\"99999999999999999999"}"#).unwrap()
            ["k"],
        json!("99999999999999999999")
    );
}

#[test]
fn a_repeated_member_is_refused_with_its_place() {
    assert_eq!(
        parse_text(b"{\"a\": 1,\n \"a\": 2}"),
        Err(JsonTextError::DuplicateKey { line: 2, column: 4 })
    );
    assert!(matches!(
        parse_text(br#"[{"x": {"y": 1, "y": 1}}]"#),
        Err(JsonTextError::DuplicateKey { .. })
    ));
    // The same name in two objects is two members.
    assert!(parse_text(br#"[{"a": 1}, {"a": 2}]"#).is_ok());
}

#[test]
fn text_that_is_not_json_is_refused_without_quoting_it() {
    for text in [
        &b""[..],
        b"{",
        b"{\"secret-4242\"}",
        b"[1] [2]",
        b"\"\\ud800\"",
        b"\"\xff\"",
        b"1e400",
        b"NaN",
    ] {
        let error = parse_text(text).unwrap_err();
        assert!(matches!(error, JsonTextError::Syntax { .. }), "{error:?}");
        assert!(!error.to_string().contains("4242"));
        assert_eq!(error.code(), "json_syntax");
    }
}

#[test]
fn text_round_trips_by_value() {
    let value = parse_text(br#"{"b": 1.0, "a": [0.1, -0.0]}"#).unwrap();
    let text = to_text(&value).unwrap();
    assert_eq!(parse_text(&text).unwrap(), value);
}

#[test]
fn escapes_and_unicode_decode_as_serde_json_reads_them() {
    let text =
        r#"["\"\\\/\b\f\n\r\t", "\u00e9\u4e2d", "\ud83d\ude00", "é中😀", "a\u0000b"]"#.as_bytes();
    assert_eq!(
        parse_text(text).unwrap(),
        serde_json::from_slice::<Value>(text).unwrap()
    );
    for bad in [
        &br#""\ud800""#[..],
        br#""\ud800A""#,
        br#""\udc00""#,
        br#""\x""#,
        br#""\u12""#,
        br#""\u12g4""#,
        b"\"a\nb\"",
        b"\"\x01\"",
        b"\"\\",
    ] {
        assert!(
            matches!(parse_text(bad), Err(JsonTextError::Syntax { .. })),
            "{bad:?}"
        );
    }
}

#[test]
fn numbers_read_as_serde_json_reads_them() {
    for text in [
        &b"0"[..],
        b"-0",
        b"-0.0",
        b"1.5e3",
        b"1E-2",
        b"2e+2",
        b"0.1",
        b"-9223372036854775808",
        b"18446744073709551615",
        b"123456789012345678.5",
        b"5e-324",
        b"1e-400",
    ] {
        let ours = parse_text(text).unwrap();
        let theirs: Value = serde_json::from_slice(text).unwrap();
        assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(text));
        assert_eq!(
            ours.as_f64().map(f64::to_bits),
            theirs.as_f64().map(f64::to_bits),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    for bad in [
        &b"01"[..],
        b"-",
        b"1.",
        b".5",
        b"1e",
        b"1e+",
        b"+1",
        b"0x1",
        b"--1",
        b"1.e2",
    ] {
        assert!(
            matches!(parse_text(bad), Err(JsonTextError::Syntax { .. })),
            "{bad:?}"
        );
    }
}

#[test]
fn nesting_stops_at_serde_jsons_limit() {
    let deep = |n: usize| [vec![b'['; n], vec![b']'; n]].concat();
    assert!(parse_text(&deep(127)).is_ok());
    assert!(serde_json::from_slice::<Value>(&deep(127)).is_ok());
    assert!(matches!(
        parse_text(&deep(128)),
        Err(JsonTextError::Syntax { .. })
    ));
    assert!(serde_json::from_slice::<Value>(&deep(128)).is_err());
    let objects = |n: usize| [b"{\"a\":".repeat(n), b"1".to_vec(), vec![b'}'; n]].concat();
    assert!(parse_text(&objects(127)).is_ok());
    assert!(parse_text(&objects(128)).is_err());
}

#[test]
fn literals_and_structure_are_strict() {
    for bad in [
        &b"tru"[..],
        b"nul",
        b"falsey",
        b"[1,]",
        b"[1 2]",
        b"{\"a\" 1}",
        b"{\"a\":1,}",
        b"{1:1}",
        b"{\"a\":1 \"b\":2}",
        b"[1}",
        b"{\"a\":1]",
        b"[",
        b"{",
        b"{\"a\":",
        b"]",
    ] {
        assert!(
            matches!(parse_text(bad), Err(JsonTextError::Syntax { .. })),
            "{bad:?}"
        );
    }
    assert_eq!(
        parse_text(b" \t\r\n[ true , false , null ] ").unwrap(),
        json!([true, false, null])
    );
    assert_eq!(parse_text(b"{ }").unwrap(), json!({}));
    assert_eq!(parse_text(b"[ ]").unwrap(), json!([]));
}

#[test]
fn a_syntax_error_names_its_line_and_column() {
    assert_eq!(
        parse_text(b"[1,\n  x]"),
        Err(JsonTextError::Syntax { line: 2, column: 3 })
    );
    assert_eq!(
        parse_text(b"?"),
        Err(JsonTextError::Syntax { line: 1, column: 1 })
    );
}

#[test]
fn long_arrays_grow_and_keep_their_order() {
    let many: Vec<u32> = (0..100).collect();
    let text = serde_json::to_vec(&many).unwrap();
    assert_eq!(parse_text(&text).unwrap(), json!(many));
}

#[test]
fn to_text_writes_exactly_its_length() {
    let value = json!({"name": "Alice \"A\" \u{e9}", "n": [1.5, -2, 18446744073709551615u64]});
    let text = to_text(&value).unwrap();
    assert_eq!(text.len(), text.capacity(), "sized before it is written");
    assert_eq!(text, serde_json::to_vec(&value).unwrap());
}

#[test]
fn a_string_is_decoded_into_a_buffer_its_raw_length() {
    // The buffer is sized once, to the raw text between the quotes, so
    // it never grows: an escaped quote does not end the count.
    for (text, raw) in [
        (&br#""abc""#[..], 3),
        (br#""a\"b\\""#, 6),
        (br#""\u00e9x""#, 7),
        (br#""""#, 0),
    ] {
        let Value::String(decoded) = parse_text(text).unwrap() else {
            panic!("a string")
        };
        assert_eq!(decoded.capacity(), raw, "{}", String::from_utf8_lossy(text));
    }
    assert_eq!(raw_len(b"ab"), 2, "an unterminated string runs to the end");
}

#[test]
fn an_array_grows_by_doubling_from_four() {
    let mut items = Vec::new();
    let mut capacities = Vec::new();
    for n in 0..9 {
        push_wiping(&mut items, json!(n));
        capacities.push(items.capacity());
    }
    assert_eq!(capacities, [4, 4, 4, 4, 8, 8, 8, 8, 16]);
    assert_eq!(items, (0..9).map(|n| json!(n)).collect::<Vec<_>>());
}

mod differential {
    use super::*;
    use proptest::prelude::*;

    fn document() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            any::<u64>().prop_map(|n| json!(n)),
            any::<f64>()
                .prop_filter("finite", |f| f.is_finite())
                .prop_map(|f| json!(f)),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// Every document serde_json writes, compact or pretty, reads
        /// back to the same value, numbers to the same bits.
        #[test]
        fn reads_what_serde_json_writes(value in document()) {
            for text in [serde_json::to_vec(&value).unwrap(), serde_json::to_vec_pretty(&value).unwrap()] {
                prop_assert_eq!(&parse_text(&text).unwrap(), &value);
            }
        }

        /// Over text near JSON: whatever this parser reads, serde_json
        /// reads to the same value; whatever serde_json reads and this
        /// one refuses is a repeated member or an integer out of range.
        #[test]
        fn agrees_with_serde_json_on_arbitrary_text(text in r#"[\[\]{}",:0-9eE.+\- tfrunlasa\\\\u]{0,24}"#) {
            let ours = parse_text(text.as_bytes());
            let theirs = serde_json::from_slice::<Value>(text.as_bytes());
            match (ours, theirs) {
                (Ok(ours), Ok(theirs)) => prop_assert_eq!(ours, theirs),
                (Ok(ours), Err(_)) => prop_assert!(false, "read {} that serde_json refuses", ours),
                (Err(JsonTextError::Syntax { .. }), Ok(theirs)) => {
                    prop_assert!(false, "refused {:?} that serde_json reads as {}", text, theirs)
                }
                _ => {}
            }
        }
    }
}
