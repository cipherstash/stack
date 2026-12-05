use serde_json::{json, Value};

use super::*;

/// What `metadata` sends, as JSON: `None` when it sends nothing.
fn sent(metadata: AuditMetadata) -> Option<Value> {
    metadata
        .into_unverified()
        .map(|unverified| serde_json::to_value(&*unverified).unwrap())
}

#[test]
fn len_counts_distinct_keys() {
    let empty = AuditMetadata::new();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    let two = empty.with("a", 1).with("b", 2).with("a", 3);
    assert!(!two.is_empty());
    assert_eq!(two.len(), 2);
}

#[test]
fn empty_metadata_sends_nothing() {
    assert_eq!(sent(AuditMetadata::new()), None);
    assert_eq!(
        sent(AuditMetadata::new().with("purpose", "export")),
        Some(json!({ "purpose": "export" }))
    );
}

#[test]
fn every_kind_of_value_is_sent_as_given() {
    let metadata = AuditMetadata::new()
        .with("flag", true)
        .with("text", "list issues")
        .with("owned", String::from("req_01J9Z3"))
        .with("i8", i8::MIN)
        .with("i16", i16::MIN)
        .with("i32", i32::MIN)
        .with("i64", i64::MAX)
        .with("u8", u8::MAX)
        .with("u16", u16::MAX)
        .with("u32", u32::MAX)
        .with("f32", 0.5f32)
        .with("f64", 0.25)
        .with("null", None::<bool>)
        .with("some", Some(7))
        .with("list", vec![Some(1), None])
        .with("nested", AuditMetadata::new().with("team", "platform"));
    assert_eq!(
        sent(metadata),
        Some(json!({
            "flag": true,
            "text": "list issues",
            "owned": "req_01J9Z3",
            "i8": i8::MIN,
            "i16": i16::MIN,
            "i32": i32::MIN,
            "i64": i64::MAX,
            "u8": u8::MAX,
            "u16": u16::MAX,
            "u32": u32::MAX,
            "f32": 0.5,
            "f64": 0.25,
            "null": null,
            "some": 7,
            "list": [1, null],
            "nested": { "team": "platform" },
        }))
    );
}

#[test]
fn a_float_that_is_not_finite_is_sent_as_null() {
    let metadata = AuditMetadata::new()
        .with("nan", f64::NAN)
        .with("infinity", f32::INFINITY)
        .with("finite", f64::MAX);
    assert_eq!(
        sent(metadata),
        Some(json!({ "nan": null, "infinity": null, "finite": f64::MAX }))
    );
}

#[test]
fn a_later_fact_replaces_an_earlier_one() {
    let metadata = AuditMetadata::new()
        .with("purpose", "first")
        .with("purpose", "second");
    assert_eq!(metadata, AuditMetadata::new().with("purpose", "second"));
}

#[test]
fn debug_shows_keys_not_values() {
    let metadata = AuditMetadata::new()
        .with("user", "alice@example.com")
        .with("purpose", "export");
    assert_eq!(
        format!("{metadata:?}"),
        r#"AuditMetadata { keys: ["purpose", "user"] }"#
    );
    assert_eq!(
        format!("{:?}", AuditValue::from("alice@example.com")),
        "AuditValue { .. }"
    );
    let audited = format!("{:?}", Audited::new("the call", metadata));
    assert_eq!(audited, r#"Audited { call: "the call", .. }"#);
}

// ---- from data -------------------------------------------------------

/// `value` as a frame, the form a language binding sends, read back as
/// metadata.
fn from_frame<T: serde::Serialize>(value: &T) -> Result<AuditMetadata, String> {
    use crate::AsProtectedRef as _;
    let frame = recipher_frame::serde::to_vec(value).expect("the value is a frame");
    // `risky_ref`: the reader takes plain bytes, and the frame holds this
    // test's own values, which are not secret.
    recipher_frame::serde::from_slice(frame.as_protected_ref().risky_ref())
        .map_err(|e| e.to_string())
}

/// One entry, `{"fact": value}`, as a frame.
fn fact<T: serde::Serialize>(value: T) -> Result<AuditMetadata, String> {
    from_frame(&std::collections::BTreeMap::from([("fact", value)]))
}

/// Bytes, written as a frame's bytes leaf and not as a list of integers.
struct Bytes<'a>(&'a [u8]);

impl serde::Serialize for Bytes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

fn every_kind() -> Value {
    json!({
        "flag": true,
        "text": "list issues",
        "negative": -7,
        "positive": 250,
        "float": 0.25,
        "null": null,
        "list": [1, null, "two", [3]],
        "nested": { "team": "platform", "deeper": { "rows": 2 } },
    })
}

fn every_kind_built() -> AuditMetadata {
    AuditMetadata::new()
        .with("flag", true)
        .with("text", "list issues")
        .with("negative", -7)
        .with("positive", 250)
        .with("float", 0.25)
        .with("null", None::<bool>)
        .with(
            "list",
            vec![
                AuditValue::from(1),
                AuditValue::from(None::<bool>),
                AuditValue::from("two"),
                AuditValue::from(vec![3]),
            ],
        )
        .with(
            "nested",
            AuditMetadata::new()
                .with("team", "platform")
                .with("deeper", AuditMetadata::new().with("rows", 2)),
        )
}

#[test]
fn data_reads_as_the_builder_builds() {
    // Owned text, borrowed text, and a frame: the three ways text and
    // numbers reach the reader.
    let owned: AuditMetadata = serde_json::from_value(every_kind()).unwrap();
    assert_eq!(owned, every_kind_built());
    let text = every_kind().to_string();
    let borrowed: AuditMetadata = serde_json::from_str(&text).unwrap();
    assert_eq!(borrowed, every_kind_built());
    assert_eq!(from_frame(&every_kind()), Ok(every_kind_built()));
    // What is read is what is sent.
    assert_eq!(sent(owned), Some(every_kind()));
}

#[test]
fn an_empty_map_reads_as_empty_metadata() {
    let empty: AuditMetadata = serde_json::from_value(json!({})).unwrap();
    assert!(empty.is_empty());
    assert_eq!(sent(empty), None);
}

#[test]
fn an_integer_of_any_width_is_read_when_it_fits() {
    let max = AuditMetadata::new().with("fact", i64::MAX);
    let min = AuditMetadata::new().with("fact", i64::MIN);
    assert_eq!(
        fact(i8::MIN),
        Ok(AuditMetadata::new().with("fact", i8::MIN))
    );
    assert_eq!(
        fact(u32::MAX),
        Ok(AuditMetadata::new().with("fact", u32::MAX))
    );
    assert_eq!(fact(i64::MIN), Ok(min.clone()));
    assert_eq!(fact(i64::MAX.unsigned_abs()), Ok(max.clone()));
    assert_eq!(fact(i128::from(i64::MIN)), Ok(min));
    assert_eq!(fact(u128::from(i64::MAX.unsigned_abs())), Ok(max));
}

#[test]
fn an_integer_that_does_not_fit_is_refused_and_not_shown() {
    let above = i64::MAX.unsigned_abs() + 1;
    let refused = [
        (fact(above), above.to_string()),
        (fact(u64::MAX), u64::MAX.to_string()),
        (fact(i128::from(above)), above.to_string()),
        (
            fact(i128::from(i64::MIN) - 1),
            (i128::from(i64::MIN) - 1).to_string(),
        ),
        (fact(u128::MAX), u128::MAX.to_string()),
    ];
    for (result, integer) in refused {
        let message = result.expect_err("the integer does not fit");
        assert!(!message.contains(&integer), "{message}");
    }
    // A frame's reader gives one fixed message for a refused value. JSON
    // passes on the reader's own message, so that message is checked here.
    let json = serde_json::from_value::<AuditMetadata>(json!({ "fact": u64::MAX }));
    let message = json.expect_err("the integer does not fit").to_string();
    assert!(message.contains(INTEGER_TOO_WIDE), "{message}");
    assert!(!message.contains(&u64::MAX.to_string()), "{message}");
}

#[test]
fn a_float_follows_the_rules_of_the_builder() {
    assert_eq!(fact(0.5f32), Ok(AuditMetadata::new().with("fact", 0.5f32)));
    assert_eq!(fact(0.25f64), Ok(AuditMetadata::new().with("fact", 0.25)));
    let null = AuditMetadata::new().with("fact", None::<bool>);
    assert_eq!(fact(f64::NAN), Ok(null.clone()));
    assert_eq!(fact(f32::INFINITY), Ok(null.clone()));
    assert_eq!(fact(f64::NEG_INFINITY), Ok(null));
}

#[test]
fn bytes_are_refused_and_not_shown() {
    let message = fact(Bytes(b"secret")).expect_err("bytes have no form");
    assert!(!message.contains("secret"), "{message}");
    let in_a_list = fact(vec![Bytes(b"secret")]).expect_err("bytes have no form");
    assert!(!in_a_list.contains("secret"), "{in_a_list}");
    // A frame's reader gives one fixed message. serde's own reader of
    // bytes passes on this reader's words.
    let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"secret");
    let message = Fact::deserialize(bytes)
        .map(|_| ())
        .expect_err("bytes have no form")
        .to_string();
    assert!(message.contains("a bool, an integer, a float"), "{message}");
    assert!(!message.contains("secret"), "{message}");
}

#[test]
fn a_key_that_appears_twice_is_refused() {
    for text in [
        r#"{ "purpose": "first", "purpose": "second" }"#,
        r#"{ "nested": { "purpose": "first", "purpose": "second" } }"#,
        r#"{ "list": [{ "purpose": "first", "purpose": "second" }] }"#,
    ] {
        let message = serde_json::from_str::<AuditMetadata>(text)
            .expect_err("the key appears twice")
            .to_string();
        assert!(message.contains("a key that appears twice"), "{message}");
        assert!(!message.contains("first") && !message.contains("second"));
    }
    // The same key in two different maps is two facts.
    let apart = r#"{ "purpose": "a", "nested": { "purpose": "b" } }"#;
    assert_eq!(
        serde_json::from_str::<AuditMetadata>(apart).unwrap().len(),
        2
    );
}

#[test]
fn only_a_map_is_metadata_and_the_error_does_not_show_the_data() {
    // Each value holds a marker, as text or as digits. No message may
    // show one.
    let shown = ["marker", "424242"];
    for not_a_map in [
        json!(null),
        json!(["marker", 424242]),
        json!("marker"),
        json!(424242),
        json!(-424242),
        json!(424242.5),
        json!(true),
    ] {
        let owned = serde_json::from_value::<AuditMetadata>(not_a_map.clone())
            .expect_err("not a map")
            .to_string();
        let text = not_a_map.to_string();
        let borrowed = serde_json::from_str::<AuditMetadata>(&text)
            .expect_err("not a map")
            .to_string();
        for message in [owned, borrowed] {
            assert!(message.contains("a map of audit metadata"), "{message}");
            assert!(!shown.iter().any(|s| message.contains(s)), "{message}");
            assert!(!message.contains("true"), "{message}");
        }
    }
    // The wide integers and one character reach the same refusal.
    use serde::de::value::{CharDeserializer, Error, I128Deserializer, U128Deserializer};
    let wide = [
        AuditMetadata::deserialize(I128Deserializer::<Error>::new(-424242)),
        AuditMetadata::deserialize(U128Deserializer::<Error>::new(424242)),
        AuditMetadata::deserialize(CharDeserializer::<Error>::new('q')),
    ];
    for result in wide {
        let message = result.expect_err("not a map").to_string();
        assert_eq!(message, NOT_A_MAP);
    }
    assert!(from_frame(&None::<bool>).is_err());
    assert!(from_frame(&"marker").is_err());
}

#[test]
fn a_key_that_is_not_text_is_refused_and_not_shown() {
    use serde::de::value::{Error, MapDeserializer};
    fn refused<'de, K>(key: K) -> String
    where
        K: serde::de::IntoDeserializer<'de, Error>,
    {
        let map = MapDeserializer::<_, Error>::new(std::iter::once((key, true)));
        AuditMetadata::deserialize(map)
            .expect_err("the key is not text")
            .to_string()
    }
    for message in [
        refused(424242u64),
        refused(-424242i64),
        refused(424242i128),
        refused(424242u128),
        refused(424242.5f64),
        refused(true),
    ] {
        assert_eq!(message, KEY_NOT_TEXT);
    }
    // serde's own message for a key of another kind names the kind, and
    // says what the reader takes.
    let unit = refused(());
    assert!(unit.contains("a text key"), "{unit}");
    // Text keys are read, owned or borrowed.
    let owned = MapDeserializer::<_, Error>::new(std::iter::once((String::from("k"), true)));
    let borrowed = MapDeserializer::<_, Error>::new(std::iter::once(("k", true)));
    let want = AuditMetadata::new().with("k", true);
    assert_eq!(AuditMetadata::deserialize(owned).unwrap(), want);
    assert_eq!(AuditMetadata::deserialize(borrowed).unwrap(), want);
}

#[test]
fn serde_json_reads_a_number_above_u64_as_a_float() {
    // The limit the type documents: serde_json gives this reader a
    // float, so the reader cannot refuse the number as an integer.
    let wide: AuditMetadata =
        serde_json::from_str(r#"{ "fact": 99999999999999999999999 }"#).unwrap();
    assert_eq!(wide, AuditMetadata::new().with("fact", 1e23));
}

#[test]
fn an_optional_value_reads_as_the_value_or_as_null() {
    use serde::de::value::Error;
    let none = FactVisitor.visit_none::<Error>().unwrap();
    assert_eq!(none, AuditValue::from(None::<bool>));
    let some = FactVisitor.visit_some(json!(7)).unwrap();
    assert_eq!(some, AuditValue::from(7));
}
