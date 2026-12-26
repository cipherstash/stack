//! The EQL v4 types Stack Encrypt produces besides `TextEq`: the
//! storage-only integer, smallint, bigint, boolean, float, text and JSON
//! types, the integer and float equality types, and `TextMatch`.
//!
//! Each type must round-trip through both entry points (the typed
//! `encrypt_into_with_context` and the by-name dispatch a Go plan reaches),
//! seal exactly the leaf the same value's frame seals as (what the Go SDK
//! writes for a plain field of that kind) and open the leaf a frame sealed,
//! and refuse a value of another kind.

mod common;

use eql_bindings::encryption::targets::{self as targets, TargetError};
use eql_bindings::encryption::{CiphertextVisitor, NativeCiphertextVisitor as NativeLeaf};
use eql_bindings::v3::terms::Ciphertext;
use eql_bindings::v4::plaintext::JsonPlaintext;
use eql_bindings::v4::{bigint, boolean, double, integer, json, real, smallint, text};
use eql_bindings::Identifier;
use serde::{de::DeserializeOwned, Serialize};
use stack_encrypt::dynamic::{frame::OwnedFrame, ValueKind};
use stack_encrypt::sealed::{Reader, Visitor};
use stack_encrypt::{CipherText, DecryptFrom, Encrypt, EncryptInto, Label, NonEmpty};

/// A Rust value as the engine's runtime plaintext: its frame.
fn frame<T: Encrypt>(value: T) -> OwnedFrame {
    OwnedFrame::of(value).unwrap()
}

/// Whether two frames hold the same value of the same kind: the frame
/// carries both, and a float's bit pattern, so `-0.0` and a NaN's payload
/// count.
fn same(a: &OwnedFrame, b: &OwnedFrame) -> bool {
    a.frame().as_bytes() == b.frame().as_bytes()
}

fn column() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "age").unwrap()
}

fn label() -> Label {
    Label::new(["users", "age"]).unwrap()
}

/// The refusal a dispatch returned; `Pending` has no `Debug`.
fn refused<T>(result: Result<T, TargetError>) -> TargetError {
    match result {
        Err(error) => error,
        Ok(_) => panic!("the dispatch accepted what it should have refused"),
    }
}

/// The JSON a stored v4 value serializes to: version 4, the column, and the
/// ciphertext with the producer marker.
fn assert_v4_envelope<T: Serialize>(stored: &T, keys: &[&str]) {
    let json = serde_json::to_value(stored).unwrap();
    assert_eq!(json["v"], 4, "Stack Encrypt writes EQL v4");
    assert_eq!(json["i"], serde_json::json!({"t": "users", "c": "age"}));
    assert!(json["c"].as_str().unwrap().starts_with("stack-encrypt:1:"));
    let mut found: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    found.sort_unstable();
    let mut expected = keys.to_vec();
    expected.sort_unstable();
    assert_eq!(found, expected);
}

/// What the stored ciphertext opens to as a frame: the leaf a plain Go
/// field of the same kind seals, read back as the engine's runtime value.
async fn as_frame(
    cipher: &stack_encrypt::StackCipher<common::RecordingKeySource>,
    c: Ciphertext,
) -> OwnedFrame {
    let native = c.read(NativeLeaf).unwrap();
    cipher.decrypt(native, column()).await.unwrap()
}

/// The other direction: the `c` a plain field of `value`'s kind gets when
/// its frame is sealed, as a Go SDK field without an EQL type is.
async fn sealed_from_frame(
    keyset: &stack_encrypt::KeysetCipher<'_, common::RecordingKeySource>,
    value: OwnedFrame,
) -> Ciphertext {
    match keyset.encrypt_tree(value, column()).await.unwrap() {
        CipherText::Single(leaf) => CiphertextVisitor.sealed(leaf).unwrap(),
        _ => panic!("a scalar seals as one leaf"),
    }
}

/// A storage-only v4 value of type `T` around `c`, for this test's column.
fn stored_as<T: DeserializeOwned>(c: Ciphertext) -> T {
    serde_json::from_value(serde_json::json!({
        "v": 4,
        "i": {"t": "users", "c": "age"},
        "c": c,
    }))
    .unwrap()
}

/// Run one named target over `value` and read the stored JSON back as `T`.
async fn by_name<T: DeserializeOwned>(
    keyset: &stack_encrypt::KeysetCipher<'_, common::RecordingKeySource>,
    name: &str,
    value: OwnedFrame,
) -> T {
    let bytes = targets::encrypt(name, keyset, &label(), value.frame())
        .unwrap()
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// A sample plaintext of each kind a producible type takes.
fn sample(kind: ValueKind) -> OwnedFrame {
    match kind {
        ValueKind::Int16 => frame::<i16>(i16::MIN),
        ValueKind::Int32 => frame::<i32>(-42),
        ValueKind::Int64 => frame::<i64>(i64::MIN + 1),
        ValueKind::Bool => frame::<bool>(true),
        ValueKind::Float32 => frame::<f32>(-0.0),
        ValueKind::Float64 => frame::<f64>(f64::NAN),
        ValueKind::String => frame("a private note"),
        ValueKind::Date => frame(common::date_of_days(-719_162)),
        ValueKind::Timestamp => frame(common::timestamp_of(-1, 999_999_999)),
        ValueKind::Decimal => frame(common::decimal_of(-123_450, 2)),
        other => panic!("no sample for {other:?}: add one with the type that takes it"),
    }
}

#[tokio::test]
async fn integers_round_trip_and_seal_the_leaf_their_frame_seals() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for value in [0, 42, -7, i32::MIN, i32::MAX] {
        let stored: integer::Integer = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_v4_envelope(&stored, &["v", "i", "c"]);

        let opened = i32::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened, value);
        assert!(same(
            &as_frame(&cipher, stored.c.clone()).await,
            &frame(value)
        ));

        // The by-name dispatch runs the same plan.
        let named: integer::Integer = by_name(&keyset, "Integer", frame::<i32>(value)).await;
        let opened = targets::decrypt(
            "Integer",
            &cipher,
            &label(),
            &serde_json::to_vec(&named).unwrap(),
        )
        .unwrap()
        .await
        .unwrap();
        assert!(same(&opened, &frame(value)));
    }

    for value in [0i16, -1, i16::MIN, i16::MAX] {
        let stored: smallint::Smallint = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_v4_envelope(&stored, &["v", "i", "c"]);
        let opened = i16::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened, value);
        assert!(same(
            &as_frame(&cipher, stored.c.clone()).await,
            &frame(value)
        ));
        let named: smallint::Smallint = by_name(&keyset, "Smallint", frame::<i16>(value)).await;
        let opened = targets::decrypt(
            "Smallint",
            &cipher,
            &label(),
            &serde_json::to_vec(&named).unwrap(),
        )
        .unwrap()
        .await
        .unwrap();
        assert!(same(&opened, &frame(value)));
    }

    for value in [0i64, -1, i64::MIN, i64::MAX] {
        let stored: bigint::Bigint = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_v4_envelope(&stored, &["v", "i", "c"]);
        let opened = i64::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened, value);
        assert!(same(
            &as_frame(&cipher, stored.c.clone()).await,
            &frame(value)
        ));
    }
}

/// The `hm` the named type stores for `value`, and the one its query twin
/// derives.
async fn eq_terms(
    keyset: &stack_encrypt::KeysetCipher<'_, common::RecordingKeySource>,
    name: &str,
    value: OwnedFrame,
) -> (serde_json::Value, serde_json::Value) {
    let stored: serde_json::Value = by_name(keyset, name, again(&value)).await;
    let query = targets::query(
        name,
        &common::index_of(name),
        keyset,
        &label(),
        value.frame(),
    )
    .unwrap()
    .await
    .unwrap();
    let query: serde_json::Value = serde_json::from_slice(&query).unwrap();
    (stored["hm"].clone(), query["hm"].clone())
}

/// The equality term follows ADR-0002's semantic baseline: integers of
/// either width share one term for one value, and a float's `-0.0` and every
/// NaN fold to one value each, as Postgres's own `float8 =` treats them.
#[tokio::test]
async fn number_equality_terms_follow_the_semantic_baseline() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let hm = |name: &'static str, value: OwnedFrame| {
        let keyset = &keyset;
        async move {
            let (stored, query) = eq_terms(keyset, name, value).await;
            assert!(stored.is_string(), "{name} stores an hm: {stored}");
            assert_eq!(stored, query, "{name}: the query probes the stored term");
            stored
        }
    };

    assert_ne!(
        hm("IntegerEq", frame::<i32>(42)).await,
        hm("IntegerEq", frame::<i32>(43)).await
    );
    assert_eq!(
        hm("IntegerEq", frame::<i32>(42)).await,
        hm("BigintEq", frame::<i64>(42)).await,
        "one integer domain for every width"
    );
    assert_eq!(
        hm("SmallintEq", frame::<i16>(42)).await,
        hm("IntegerEq", frame::<i32>(42)).await,
        "a smallint too"
    );
    assert_ne!(
        hm("SmallintEq", frame::<i16>(-1)).await,
        hm("SmallintEq", frame::<i16>(1)).await
    );

    assert_eq!(
        hm("RealEq", frame::<f32>(-0.0)).await,
        hm("RealEq", frame::<f32>(0.0)).await
    );
    assert_eq!(
        hm("RealEq", frame::<f32>(f32::from_bits(0xffc0_1234))).await,
        hm("RealEq", frame::<f32>(f32::NAN)).await
    );
    assert_eq!(
        hm("DoubleEq", frame::<f64>(-0.0)).await,
        hm("DoubleEq", frame::<f64>(0.0)).await
    );
    assert_eq!(
        hm(
            "DoubleEq",
            frame::<f64>(f64::from_bits(0xfff8_0000_0000_beef))
        )
        .await,
        hm("DoubleEq", frame::<f64>(f64::NAN)).await
    );
    assert_ne!(
        hm("DoubleEq", frame::<f64>(1.5)).await,
        hm("DoubleEq", frame::<f64>(2.5)).await
    );
    assert_eq!(
        hm("RealEq", frame::<f32>(1.5)).await,
        hm("DoubleEq", frame::<f64>(1.5)).await,
        "an f32 hashes as the f64 it widens to"
    );
    // An integer and a float are different kinds, even at one value.
    assert_ne!(
        hm("BigintEq", frame::<i64>(1)).await,
        hm("DoubleEq", frame::<f64>(1.0)).await
    );
}

/// The typed entry point stores the same term as the by-name dispatch, and
/// the ciphertext keeps the value exactly: `-0.0` folds in the term only.
#[tokio::test]
async fn number_equality_types_round_trip_through_the_typed_entry_point() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();

    let stored: integer::IntegerEq = (-7i32)
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "hm"]);
    let named: serde_json::Value = by_name(&keyset, "IntegerEq", frame::<i32>(-7)).await;
    assert_eq!(serde_json::to_value(&stored).unwrap()["hm"], named["hm"]);
    let opened = i32::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, -7);

    let stored: smallint::SmallintEq = i16::MIN
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "hm"]);
    let named: serde_json::Value = by_name(&keyset, "SmallintEq", frame::<i16>(i16::MIN)).await;
    assert_eq!(serde_json::to_value(&stored).unwrap()["hm"], named["hm"]);
    let opened = i16::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, i16::MIN);

    let stored: bigint::BigintEq = i64::MIN
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "hm"]);
    let opened = i64::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, i64::MIN);

    let stored: real::RealEq = (-0.0f32)
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "hm"]);
    let opened = f32::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened.to_bits(), (-0.0f32).to_bits());

    let stored: double::DoubleEq = f64::NAN
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "hm"]);
    let opened = f64::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened.to_bits(), f64::NAN.to_bits());
}

#[tokio::test]
async fn booleans_and_floats_round_trip_as_storage_only_types() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for value in [true, false] {
        let stored: boolean::Boolean = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_v4_envelope(&stored, &["v", "i", "c"]);
        let opened = bool::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened, value);
        assert!(same(&as_frame(&cipher, stored.c).await, &frame(value)));
    }
    // Floats seal their bit pattern: -0.0 and a NaN's payload survive.
    for value in [1.5f32, -0.0, f32::NAN, f32::INFINITY] {
        let stored: real::Real = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let opened = f32::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened.to_bits(), value.to_bits());
        assert!(same(&as_frame(&cipher, stored.c).await, &frame(value)));
    }
    for value in [2.25f64, -0.0, f64::NAN] {
        let stored: double::Double = value
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let opened = f64::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened.to_bits(), value.to_bits());
        assert!(same(&as_frame(&cipher, stored.c).await, &frame(value)));
    }
}

/// The document the storage-only `Json` tests seal.
fn profile() -> serde_json::Value {
    serde_json::json!({
        "name": "Ada Lovelace",
        "age": 36,
        "tags": ["maths", "engines"],
        "nickname": null,
        "address": {"city": "London", "since": 1835.5},
    })
}

/// [`profile`] as the engine writes it: the text `c` holds.
fn profile_text() -> String {
    serde_json::to_string(&profile()).unwrap()
}

/// The document a `json` field opened to: its text, in a bytes value.
fn document_of(opened: &OwnedFrame) -> serde_json::Value {
    assert_eq!(
        opened.frame().kind(),
        Some(ValueKind::Bytes),
        "a document opens to its text, in bytes"
    );
    stack_encrypt::dynamic::read_json(opened.frame())
        .expect("a document")
        .value()
        .clone()
}

/// The storage-only `Json` type: one ciphertext, no index. The document is
/// sealed as its JSON text in one text leaf, so `c` opens as that text.
#[tokio::test]
async fn a_json_document_round_trips_as_a_storage_only_type() {
    let (cipher, calls) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for document in [
        profile(),
        serde_json::json!(null),
        serde_json::json!(true),
        serde_json::json!(-7),
        serde_json::json!(18_446_744_073_709_551_615u64),
        serde_json::json!(0.1),
        serde_json::json!("text"),
        serde_json::json!([]),
        serde_json::json!({}),
    ] {
        let stored: json::Json = JsonPlaintext::from(document.clone())
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_v4_envelope(&stored, &["v", "i", "c"]);
        let opened = JsonPlaintext::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened.value(), &document);
        // `c` holds the document's compact JSON text, as a text leaf: the
        // leaf a plain text field holding that text seals.
        let text = serde_json::to_string(&document).unwrap();
        assert!(same(
            &as_frame(&cipher, stored.c).await,
            &frame(text.as_str())
        ));
    }
    let calls = calls.lock().unwrap();
    assert!(
        calls.generate.iter().flatten().all(|d| d == "users/age"),
        "each document is one key, under the column's descriptor: {:?}",
        calls.generate
    );
    assert!(
        calls.generate.iter().all(|request| request.len() == 1),
        "one key for each document: {:?}",
        calls.generate
    );
}

/// The owned API: `encrypt_into` wipes the plaintext it is given, and
/// `decrypt_from` returns one that wipes itself. An `Option` seals a null
/// for `None`, and a JSON `null` is a document, not a `None`.
#[tokio::test]
async fn a_json_document_round_trips_through_the_owned_api() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let stored: json::Json = JsonPlaintext::from(profile())
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c"]);
    // The stored identifier is the context: no column is passed to open it.
    let opened = JsonPlaintext::decrypt_from(stored.clone(), &keyset)
        .await
        .unwrap();
    assert_eq!(opened.value(), &profile());
    let opened = JsonPlaintext::decrypt_from_with_context(stored.clone(), &keyset, column())
        .await
        .unwrap();
    assert_eq!(opened.value(), &profile());
    // Under another column the value is refused.
    let other = Identifier::for_column("users", "other").unwrap();
    assert!(
        JsonPlaintext::decrypt_from_with_context(stored, &keyset, other)
            .await
            .is_err()
    );

    let present: json::Json = Some(JsonPlaintext::from(serde_json::Value::Null))
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let opened = Option::<JsonPlaintext>::decrypt_from(present.clone(), &keyset)
        .await
        .unwrap()
        .expect("a JSON null is a document");
    assert_eq!(opened.value(), &serde_json::Value::Null);
    let absent: json::Json = None::<JsonPlaintext>
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert!(
        Option::<JsonPlaintext>::decrypt_from(absent.clone(), &keyset)
            .await
            .unwrap()
            .is_none()
    );
    // A sealed null is not a document, and has no padding: it is shorter
    // than the four characters of a JSON `null`.
    assert!(JsonPlaintext::decrypt_from(absent.clone(), &keyset)
        .await
        .is_err());
    assert!(absent.c.0.len() < present.c.0.len());
}

/// The by-name dispatch a data plan reaches: the document crosses as JSON
/// text, in a text or a bytes value, and opens to its text in a bytes
/// value. It runs the plan the typed call runs.
#[tokio::test]
async fn a_json_document_dispatches_by_name() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    // Spacing, member order and the spelling of a number are the caller's;
    // the document is stored as values.
    let spaced = r#" { "tags" : ["maths","engines"], "name":"Ada Lovelace", "nickname":null,
        "age": 36, "address": {"since": 1.8355e3, "city": "London"} } "#;
    for value in [frame(spaced), frame(spaced.as_bytes().to_vec())] {
        let stored: json::Json = by_name(&keyset, "Json", value).await;
        assert_v4_envelope(&stored, &["v", "i", "c"]);
        assert!(same(
            &as_frame(&cipher, stored.c.clone()).await,
            &frame(profile_text().as_str())
        ));
        // The typed call opens what the dispatch sealed.
        let opened = JsonPlaintext::decrypt_from_with_context(stored.clone(), &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened.value(), &profile());
        // And the dispatch opens it, through both openers.
        let bytes = serde_json::to_vec(&stored).unwrap();
        for opened in [
            targets::decrypt("Json", &cipher, &label(), &bytes)
                .unwrap()
                .await
                .unwrap(),
            targets::decrypt("Json", &keyset, &label(), &bytes)
                .unwrap()
                .await
                .unwrap(),
        ] {
            assert_eq!(document_of(&opened), profile());
            assert!(same(&opened, &frame(profile_text().into_bytes())));
        }
    }
    // The dispatch opens what the typed call sealed.
    let typed: json::Json = JsonPlaintext::from(profile())
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let opened = targets::decrypt(
        "Json",
        &cipher,
        &label(),
        &serde_json::to_vec(&typed).unwrap(),
    )
    .unwrap()
    .await
    .unwrap();
    assert_eq!(document_of(&opened), profile());

    // A storage-only type answers no query, and takes no options.
    let error = refused(targets::query(
        "Json",
        &common::index_of("Json"),
        &keyset,
        &label(),
        frame("{}").frame(),
    ));
    assert!(
        matches!(error, TargetError::NoQuery { name: "Json" }),
        "{error}"
    );
    let options = stack_encrypt::dynamic::TargetOptions::Json(Default::default());
    let error = refused(targets::encrypt_with(
        "Json",
        Some(&options),
        &keyset,
        &label(),
        frame("{}").frame(),
    ));
    assert!(
        matches!(error, TargetError::Options { name: "Json" }),
        "{error}"
    );
}

/// A value that is not a JSON document is refused before any key is
/// requested, with a code and none of the value.
#[tokio::test]
async fn a_value_that_is_not_a_json_document_is_refused_before_minting() {
    let (cipher, calls) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let secret = "s3cret-value";
    for (value, code) in [
        (
            frame(format!(r#"{{"k": "{secret}""#).as_str()),
            "json_syntax",
        ),
        (
            frame(format!(r#"{{"k": "{secret}", "k": 1}}"#).as_str()),
            "json_duplicate_key",
        ),
        (frame("18446744073709551616"), "json_integer_range"),
        (frame(b"\xff".to_vec()), "json_syntax"),
        // A document crosses as text or bytes: a number is not one.
        (frame(36i64), "json_not_text"),
        (frame(vec!["{}".to_owned()]), "json_not_text"),
    ] {
        let error = refused(targets::encrypt("Json", &keyset, &label(), value.frame()));
        assert!(
            matches!(&error, TargetError::Json { target: "Json", source } if source.code() == code),
            "{code}: {error}"
        );
        assert!(!error.to_string().contains(secret), "{error}");
    }
    assert!(
        calls.lock().unwrap().generate.is_empty(),
        "nothing was minted"
    );
}

/// A stored value that is not a `Json` document. A leaf that opens but is
/// not JSON text was written as another type; bytes of another shape are
/// not this type.
#[tokio::test]
async fn a_stored_value_that_is_not_a_json_document_is_refused() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    // JSON text a plain text field sealed is a document: `c` is the same
    // leaf either way.
    let c = sealed_from_frame(&keyset, frame(profile_text().as_str())).await;
    let opened =
        JsonPlaintext::decrypt_from_with_context(stored_as::<json::Json>(c), &cipher, column())
            .await
            .unwrap();
    assert_eq!(opened.value(), &profile());
    // Text that is not JSON, the bytes of JSON text, and a number are not.
    for value in [
        frame("not a document"),
        frame(r#"{"a": 1, "a": 2}"#),
        frame(b"{}".to_vec()),
        frame(36i64),
        frame(None::<String>),
    ] {
        let c = sealed_from_frame(&keyset, value).await;
        let error =
            JsonPlaintext::decrypt_from_with_context(stored_as::<json::Json>(c), &cipher, column())
                .await
                .unwrap_err();
        assert!(
            matches!(
                error,
                stack_encrypt::Error::OpenedType {
                    expected: "JSON document"
                }
            ),
            "{error}"
        );
    }
    // A searchable document is another type, with another shape.
    let searchable = targets::encrypt("JsonSearch", &keyset, &label(), frame("{}").frame())
        .unwrap()
        .await
        .unwrap();
    let error = refused(targets::decrypt("Json", &cipher, &label(), &searchable));
    assert!(
        matches!(error, TargetError::Stored { target: "Json", .. }),
        "{error}"
    );
}

/// The direction `LeafVisitor` and `BoolVisitor` implement: a leaf sealed
/// from a frame, as a plain Go field writes it, opens as the typed plaintext.
#[tokio::test]
async fn a_leaf_sealed_from_a_frame_opens_as_the_typed_plaintext() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let c = sealed_from_frame(&keyset, frame::<i32>(-7)).await;
    let opened =
        i32::decrypt_from_with_context(stored_as::<integer::Integer>(c), &cipher, column())
            .await
            .unwrap();
    assert_eq!(opened, -7);

    let c = sealed_from_frame(&keyset, frame::<i64>(i64::MAX)).await;
    let opened = i64::decrypt_from_with_context(stored_as::<bigint::Bigint>(c), &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, i64::MAX);

    let c = sealed_from_frame(&keyset, frame::<bool>(true)).await;
    let opened =
        bool::decrypt_from_with_context(stored_as::<boolean::Boolean>(c), &cipher, column())
            .await
            .unwrap();
    assert!(opened);

    let c = sealed_from_frame(&keyset, frame::<f32>(-0.0)).await;
    let opened = f32::decrypt_from_with_context(stored_as::<real::Real>(c), &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened.to_bits(), (-0.0f32).to_bits());

    let c = sealed_from_frame(&keyset, frame::<f64>(f64::NAN)).await;
    let opened = f64::decrypt_from_with_context(stored_as::<double::Double>(c), &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened.to_bits(), f64::NAN.to_bits());
}

/// Every producible row of the generated table, through all three by-name
/// entry points: a swapped type or plaintext in the generator fails here.
#[tokio::test]
async fn every_producible_type_dispatches_by_name() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    // A type produced from a JSON document takes JSON text, and opens to
    // text the engine wrote, not the text it was given. `JsonSearch`
    // answers the JSON operators, not one query per index:
    // tests/json_tree_data_plan.rs runs it by name. The storage-only
    // `Json` is run by name in the JSON tests below.
    let producible: Vec<_> = targets::targets()
        .iter()
        .filter(|t| t.producible && t.plaintext != Some(ValueKind::Json))
        .collect();
    assert!(!producible.is_empty());
    for target in producible {
        let name = target.name;
        let kind = target.plaintext.expect("a producible type names its kind");
        let stored = targets::encrypt(name, &keyset, &label(), sample(kind).frame())
            .unwrap()
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&stored).unwrap();
        assert_eq!(json["v"], 4, "{name}");
        let opened = targets::decrypt(name, &cipher, &label(), &stored)
            .unwrap()
            .await
            .unwrap();
        assert!(same(&opened, &sample(kind)), "{name}: opened another value");

        match target.query {
            None => {
                let error = refused(targets::query(
                    name,
                    &common::index_of(name),
                    &keyset,
                    &label(),
                    sample(kind).frame(),
                ));
                assert!(
                    matches!(error, TargetError::NoQuery { .. }),
                    "{name}: {error}"
                );
            }
            Some(_) => {
                // Asked through each index the type carries, the query
                // carries that index's term: the stored one, save a block
                // ORE term, which is encrypted under a fresh nonce each
                // time and so only has the stored one's shape. The search
                // types' queries carry it alone (EQL v4's search query
                // terms are optional); every other twin carries all of its
                // terms whatever the index.
                let term_of = |key: &str| match key {
                    "eq" => "hm",
                    "ope" => "op",
                    "match" => "bf",
                    "ore_block" => "ob",
                    other => panic!("{name}: no term for index {other}"),
                };
                for key in target.indexes {
                    let index = stack_encrypt::target::IndexSpec::parse(key).unwrap();
                    let query =
                        targets::query(name, &index, &keyset, &label(), sample(kind).frame())
                            .unwrap()
                            .await
                            .unwrap();
                    let query: serde_json::Value = serde_json::from_slice(&query).unwrap();
                    assert!(
                        query.get("c").is_none(),
                        "{name}: a query carries no ciphertext"
                    );
                    let term = term_of(key);
                    assert!(json[term].is_string() || json[term].is_array(), "{name}");
                    if term == "ob" {
                        assert!(
                            json[term].is_string() && query[term].is_string(),
                            "{name} via {key}: one block ORE term each, as hex"
                        );
                        assert_eq!(
                            query[term].as_str().unwrap().len(),
                            json[term].as_str().unwrap().len(),
                            "{name} via {key}: the query's term is the stored one's length"
                        );
                    } else {
                        assert_eq!(
                            query[term], json[term],
                            "{name} via {key}: the query carries the stored term"
                        );
                    }
                    let carried: Vec<&str> = target
                        .indexes
                        .iter()
                        .map(|key| term_of(key))
                        .filter(|term| query.get(term).is_some())
                        .collect();
                    if matches!(name, "TextSearch" | "TextSearchOre") {
                        assert_eq!(carried, [term], "{name} via {key}: its term alone");
                    } else {
                        assert_eq!(carried.len(), target.indexes.len(), "{name} via {key}");
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn storage_only_text_round_trips_through_both_entry_points() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let stored: text::Text = "a private note"
        .to_owned()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c"]);
    let opened = String::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, "a private note");

    let named: text::Text = by_name(&keyset, "Text", frame("note")).await;
    let opened = String::decrypt_from_with_context(named, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, "note");
    // A storage-only type answers no query.
    let error = refused(targets::query(
        "Text",
        &common::index_of("Text"),
        &keyset,
        &label(),
        frame("note").frame(),
    ));
    assert!(
        matches!(error, TargetError::NoQuery { name: "Text" }),
        "{error}"
    );
}

/// A match query's filter positions, which EQL's `@@` tests for containment.
fn positions(filter: &eql_bindings::v3::terms::BloomFilter) -> std::collections::BTreeSet<i16> {
    filter.0.iter().copied().collect()
}

#[tokio::test]
async fn text_match_filters_contain_their_substrings() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let stored: text::TextMatch = "Alice@Example.com"
        .to_owned()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_v4_envelope(&stored, &["v", "i", "c", "bf"]);
    assert!(
        stored.bf.0.iter().all(|&p| (0..2048).contains(&p)),
        "a 2048-bit filter"
    );
    let opened = String::decrypt_from_with_context(stored.clone(), &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, "Alice@Example.com");

    // `true` is a property of the filter: every bit a contained needle sets
    // is set in the stored value's. `false` is not: a Bloom filter can cover
    // an absent needle's bits by chance. "bob" is clear of it under the
    // test key source and the pinned configuration, so a change to either
    // can flip that case with no bug behind it.
    let all = positions(&stored.bf);
    for (needle, contained) in [
        ("alice", true),
        ("EXAMPLE", true),
        ("ice@ex", true),
        ("bob", false),
    ] {
        let query: text::TextMatchQuery = needle
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_eq!(
            positions(&query.bf.0).is_subset(&all),
            contained,
            "{needle:?} in Alice@Example.com"
        );
    }

    // The dispatch derives the same filter.
    let named: text::TextMatch = by_name(&keyset, "TextMatch", frame("Alice@Example.com")).await;
    assert_eq!(named.bf, stored.bf);

    // Text that cuts no token (one letter, or none) has no filter. A
    // stored value keeps the empty filter, which no query finds. A query of
    // such text is refused: an empty filter as a query would match every
    // row. A two-letter word is a token of its own, so its filter is not
    // empty.
    for short in ["a", "", " "] {
        let stored: text::TextMatch = short
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert!(
            stored.bf.0.is_empty(),
            "{short:?} cuts no token, so its stored filter is empty"
        );
        let query: Result<text::TextMatchQuery, _> = short
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await;
        assert!(
            query.is_err(),
            "{short:?}: a query with no token would match every row"
        );
    }
}

/// Two-letter surnames, which cut no 3-gram: each is one short-word token
/// (`EqlMatch` turns `short_words` on), so it stores into `TextMatch`, and the
/// query of the surname finds the bare value and a full name holding it,
/// whatever its case, but not a longer name it begins.
#[tokio::test]
async fn two_letter_surnames_store_and_are_found() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for &surname in SURNAMES {
        let bare: text::TextMatch = surname
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap_or_else(|error| panic!("{surname:?} stores: {error}"));
        assert!(!bare.bf.0.is_empty(), "{surname:?} stores a token");
        let query: text::TextMatchQuery = surname
            .to_lowercase()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap_or_else(|error| panic!("{surname:?} is a query: {error}"));
        assert_eq!(
            query.bf.0, bare.bf,
            "{surname:?}: the query's filter is the stored one's"
        );
        let full: text::TextMatch = format!("Mike {surname}")
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert!(
            positions(&query.bf.0).is_subset(&positions(&full.bf)),
            "{surname:?} is found in \"Mike {surname}\""
        );
        let longer: text::TextMatch = format!("Mike {surname}ward")
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert!(
            !positions(&query.bf.0).is_subset(&positions(&longer.bf)),
            "{surname:?} is not found in \"Mike {surname}ward\""
        );
        let named: text::TextMatch = by_name(&keyset, "TextMatch", frame(surname)).await;
        assert_eq!(
            named.bf, bare.bf,
            "{surname:?}: the dispatch derives the same filter"
        );
    }
}

/// A query keeps its two-letter words only when the whole query is one
/// two-letter word. The rule applies to every path that builds a query: the
/// query twins directly (`TextMatchQuery`, `TextSearchMatchQuery`), and the
/// by-name query dispatch that a binding runs.
///
/// - "Mike Ng" is its 3-grams alone, and finds "Mike Nguyen".
/// - A name typed in part, such as "ke Ng" or "san fr", finds its row.
/// - "Ng" alone is its word token. The query does not find "Nguyen".
///
/// Stored values do not change. Each still contains its word tokens.
#[tokio::test]
async fn a_query_keeps_its_two_letter_words_only_when_it_cuts_no_trigram() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let stored = |text: &'static str| {
        let keyset = &keyset;
        async move {
            let value: text::TextMatch = text
                .to_owned()
                .encrypt_into_with_context(keyset, column())
                .await
                .unwrap();
            positions(&value.bf)
        }
    };
    for (needle, text, found) in [
        ("Ng", "Ng", true),
        ("Ng", "Mike Ng", true),
        ("Ng", "Mike Nguyen", false),
        ("Mike Ng", "Mike Ng", true),
        ("Mike Ng", "Mike Nguyen", true),
        ("Mike Ng", "Mike Ngo", true),
        ("Mike Ng", "Ng", false),
        ("ke Ng", "Mike Ng", true),
        ("san fr", "San Francisco", true),
    ] {
        let row = stored(text).await;
        let matched: text::TextMatchQuery = needle
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let search: text::TextSearchMatchQuery = needle
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_eq!(
            search.bf, matched.bf,
            "{needle:?}: one filter for both query twins"
        );
        let bytes = targets::query(
            "TextMatch",
            &stack_encrypt::target::IndexSpec::parse("match").unwrap(),
            &keyset,
            &label(),
            frame(needle).frame(),
        )
        .unwrap()
        .await
        .unwrap();
        let named: text::TextMatchQuery = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            named.bf, matched.bf,
            "{needle:?}: the dispatch derives the same filter"
        );
        assert_eq!(
            positions(&matched.bf.0).is_subset(&row),
            found,
            "{needle:?} on {text:?}"
        );
    }
    // A query of 3-grams has no word token. The query's filter is the filter
    // of its 3-grams. A stored value of the same text contains them beside its
    // words.
    let query: text::TextMatchQuery = "Mike Ng"
        .to_owned()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let sent = positions(&query.bf.0);
    let whole = stored("Mike Ng").await;
    assert!(
        sent.is_subset(&whole) && sent != whole,
        "\"Mike Ng\" sends part of the filter it stores"
    );
    assert!(
        !stored("Ng").await.is_subset(&sent),
        "and not its word's token"
    );
}

/// Common two-letter surnames.
const SURNAMES: &[&str] = &[
    "Ng", "Li", "Wu", "Le", "Do", "Ho", "Yu", "Lu", "Ma", "Xu", "Hu", "Su", "Oh", "Ko", "An", "Ye",
];

/// The filter bits for one query under the test key source. The
/// configuration is part of the stored format (`EqlMatch`): if these move,
/// every stored filter stops agreeing with new queries, so a change here must
/// arrive as a new domain or payload version.
#[tokio::test]
async fn text_match_filter_positions_are_pinned() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let query: text::TextMatchQuery = "alice"
        .to_owned()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    // 3 tokens ("ali", "lic", "ice") at 6 positions each, de-duplicated.
    assert_eq!(query.bf.0 .0, PINNED_ALICE);
}

const PINNED_ALICE: [i16; 18] = [
    9, 203, 351, 542, 626, 697, 748, 872, 917, 1023, 1062, 1190, 1251, 1355, 1613, 1710, 1792, 2025,
];

#[tokio::test]
async fn a_value_of_another_kind_is_refused_not_converted() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for (name, value, expected) in [
        ("Integer", frame::<i64>(1), ValueKind::Int32),
        ("Smallint", frame::<i32>(1), ValueKind::Int16),
        ("SmallintEq", frame::<i64>(1), ValueKind::Int16),
        ("Bigint", frame::<i32>(1), ValueKind::Int64),
        ("Boolean", frame::<i32>(1), ValueKind::Bool),
        ("Real", frame::<f64>(1.0), ValueKind::Float32),
        ("Text", frame::<i32>(1), ValueKind::String),
    ] {
        let error = refused(targets::encrypt(name, &keyset, &label(), value.frame()));
        assert!(
            matches!(error, TargetError::Plaintext { target, expected: e, .. } if target == name && e == expected),
            "{name}: {error}"
        );
    }

    // A ciphertext moved into another type opens through that type's Rust
    // plaintext as vitaminc reads it: an integer of another width that fits
    // opens unchanged, one that does not fit is refused, and a value of
    // another kind is refused.
    let narrow: integer::Integer = 42i32
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let moved = bigint::Bigint {
        v: narrow.v,
        i: narrow.i.clone(),
        c: narrow.c.clone(),
        l: Default::default(),
    };
    let opened = i64::decrypt_from_with_context(moved, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, 42);

    let wide: bigint::Bigint = i64::MAX
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let moved = integer::Integer {
        v: narrow.v,
        i: wide.i,
        c: wide.c,
        l: Default::default(),
    };
    let opened = i32::decrypt_from_with_context(moved, &cipher, column()).await;
    assert!(opened.is_err(), "i64::MAX does not fit an i32");

    let moved = smallint::Smallint {
        v: narrow.v,
        i: narrow.i.clone(),
        c: narrow.c.clone(),
        l: Default::default(),
    };
    let opened = i16::decrypt_from_with_context(moved, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, 42, "an i32 that fits opens as an i16");
    let big: integer::Integer = 70_000i32
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let moved = smallint::Smallint {
        v: narrow.v,
        i: big.i,
        c: big.c,
        l: Default::default(),
    };
    let opened = i16::decrypt_from_with_context(moved, &cipher, column()).await;
    assert!(opened.is_err(), "70000 does not fit an i16");

    let flag: boolean::Boolean = true
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let moved = integer::Integer {
        v: narrow.v,
        i: flag.i,
        c: flag.c,
        l: Default::default(),
    };
    let opened = i32::decrypt_from_with_context(moved, &cipher, column()).await;
    assert!(opened.is_err(), "a bool is not an integer");
}

/// Needs an EQL v4 installation. Two-letter surnames in a `TextMatch` and a
/// `TextSearch` column. `@@` with the query of the surname finds the rows
/// that contain it as a whole word, such as "Ng" and "Mike Ng". The query
/// does not find a longer name that the surname begins. A full-name query
/// is its 3-grams, so it finds a longer name too. No query finds the two
/// rows whose text cuts no token, in either column, and a `TextMatch` query
/// built by hand with an empty filter is refused.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_finds_two_letter_surnames() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let keyset = cipher.default_keyset();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE v4_surnames (
            id int PRIMARY KEY,
            name public.eql_v4_text_match,
            search public.eql_v4_text_search
        );",
    )
    .unwrap();
    let names = [
        (1, "Ng"),
        (2, "Mike Ng"),
        (3, "Nguyen"),
        (4, "Mike Nguyen"),
        (5, "Li Wei"),
        (6, "NG, Anna"),
        // Text that cuts no token: both columns store the empty filter,
        // which each domain's CHECK accepts, and no query below finds it.
        (7, "A"),
        (8, ""),
    ];
    for (id, name) in names {
        let (matched, search) = runtime.block_on(async {
            let matched: text::TextMatch = name
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            let search: text::TextSearch = name
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            (matched, search)
        });
        db.execute(
            "INSERT INTO v4_surnames VALUES ($1,
                $2::text::jsonb::public.eql_v4_text_match,
                $3::text::jsonb::public.eql_v4_text_search)",
            &[
                &id,
                &serde_json::to_string(&matched).unwrap(),
                &serde_json::to_string(&search).unwrap(),
            ],
        )
        .unwrap();
    }
    let mut found = |needle: &str| -> (Vec<i32>, Vec<i32>) {
        let (matched, search) = runtime.block_on(async {
            let matched: text::TextMatchQuery = needle
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            let search: text::TextSearchMatchQuery = needle
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            (matched, text::TextSearchQuery::from(search))
        });
        let ids = |rows: Vec<postgres::Row>| rows.iter().map(|r| r.get(0)).collect();
        (
            ids(db
                .query(
                    "SELECT id FROM v4_surnames WHERE name @@ $1::text::jsonb::eql_v4.query_text_match ORDER BY id",
                    &[&serde_json::to_string(&matched).unwrap()],
                )
                .unwrap()),
            ids(db
                .query(
                    "SELECT id FROM v4_surnames WHERE search @@ $1::text::jsonb::eql_v4.query_text_search ORDER BY id",
                    &[&serde_json::to_string(&search).unwrap()],
                )
                .unwrap()),
        )
    };
    for (needle, want) in [
        ("ng", vec![1, 2, 6]),
        ("Ng", vec![1, 2, 6]),
        ("Mike Ng", vec![2, 4]),
        ("ke Ng", vec![2, 4]),
        ("Nguyen", vec![3, 4]),
        ("li", vec![5]),
        ("Wei", vec![5]),
    ] {
        let (matched, search) = found(needle);
        assert_eq!(matched, want, "TextMatch @@ {needle:?}");
        assert_eq!(search, want, "TextSearch @@ {needle:?}");
    }

    // An operand built by hand with an empty filter is refused. Stack
    // Encrypt never builds one. Without the refusal, the operand would find
    // rows 7 and 8, which no match query should find.
    let mut empty = runtime.block_on(async {
        let query: text::TextMatchQuery = "Nguyen"
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        serde_json::to_value(&query).unwrap()
    });
    empty["bf"] = serde_json::json!([]);
    let error = db
        .query(
            "SELECT id FROM v4_surnames WHERE name @@ $1::text::jsonb::eql_v4.query_text_match",
            &[&empty.to_string()],
        )
        .expect_err("a match query with an empty filter is refused");
    assert_eq!(
        error.code().map(postgres::error::SqlState::code),
        Some("22023"),
        "an empty filter is an invalid parameter value: {error}"
    );
    let message = error
        .as_db_error()
        .map(|e| e.message().to_owned())
        .unwrap_or_default();
    assert!(
        message.contains("eql_v4.query_text_match value has no \"bf\" term"),
        "the message names the domain and the term: {message}"
    );
}

/// Needs an EQL v4 installation; uses fresh real ciphertext with a fake key
/// source.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_and_queries_every_producible_v4_type() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let keyset = cipher.default_keyset();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE v4_types (
            id int PRIMARY KEY,
            age public.eql_v4_integer,
            balance public.eql_v4_bigint,
            active public.eql_v4_boolean,
            ratio public.eql_v4_real,
            score public.eql_v4_double,
            note public.eql_v4_text,
            name public.eql_v4_text_match,
            profile public.eql_v4_json
        );",
    )
    .unwrap();

    let json = |value: &dyn erased::Json| value.to_json();
    for (id, age, balance) in [(1, 42, 10i64), (2, 7, 20), (3, 42, 30)] {
        let row = runtime.block_on(async {
            (
                age.encrypt_into_with_context::<integer::Integer, _>(&keyset, column())
                    .await
                    .unwrap(),
                balance
                    .encrypt_into_with_context::<bigint::Bigint, _>(&keyset, column())
                    .await
                    .unwrap(),
                (id % 2 == 0)
                    .encrypt_into_with_context::<boolean::Boolean, _>(&keyset, column())
                    .await
                    .unwrap(),
                0.5f32
                    .encrypt_into_with_context::<real::Real, _>(&keyset, column())
                    .await
                    .unwrap(),
                0.25f64
                    .encrypt_into_with_context::<double::Double, _>(&keyset, column())
                    .await
                    .unwrap(),
                "note"
                    .to_owned()
                    .encrypt_into_with_context::<text::Text, _>(&keyset, column())
                    .await
                    .unwrap(),
                format!("user{id}@example.com")
                    .encrypt_into_with_context::<text::TextMatch, _>(&keyset, column())
                    .await
                    .unwrap(),
                JsonPlaintext::from(profile())
                    .encrypt_into_with_context::<json::Json, _>(&keyset, column())
                    .await
                    .unwrap(),
            )
        });
        db.execute(
            "INSERT INTO v4_types VALUES ($1,
                $2::text::jsonb::public.eql_v4_integer,
                $3::text::jsonb::public.eql_v4_bigint,
                $4::text::jsonb::public.eql_v4_boolean,
                $5::text::jsonb::public.eql_v4_real,
                $6::text::jsonb::public.eql_v4_double,
                $7::text::jsonb::public.eql_v4_text,
                $8::text::jsonb::public.eql_v4_text_match,
                $9::text::jsonb::public.eql_v4_json)",
            &[
                &id,
                &json(&row.0),
                &json(&row.1),
                &json(&row.2),
                &json(&row.3),
                &json(&row.4),
                &json(&row.5),
                &json(&row.6),
                &json(&row.7),
            ],
        )
        .unwrap();
    }

    let mut matching = |needle: &str| -> Vec<i32> {
        let probe: text::TextMatchQuery = runtime
            .block_on(async {
                needle
                    .to_owned()
                    .encrypt_into_with_context(&keyset, column())
                    .await
            })
            .unwrap();
        db.query(
            "SELECT id FROM v4_types WHERE name @@ $1::text::jsonb::eql_v4.query_text_match ORDER BY id",
            &[&json(&probe)],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
    };
    assert_eq!(matching("example.com"), [1, 2, 3], "TextMatch: every row");
    assert_eq!(matching("user2"), [2], "TextMatch: one row");
    assert_eq!(matching("nobody"), Vec::<i32>::new(), "TextMatch: none");

    // Known gap in the SQL (#1171), pinned so its fix shows here: with the
    // query on the left, `@@` asks whether the query's filter contains the
    // stored value's, so that operand order finds nothing. Only
    // `stored @@ query` works until then; the README says so.
    let probe: text::TextMatchQuery = runtime
        .block_on(async {
            "user2"
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
        })
        .unwrap();
    let reversed: Vec<i32> = db
        .query(
            "SELECT id FROM v4_types WHERE $1::text::jsonb::eql_v4.query_text_match @@ name",
            &[&json(&probe)],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        reversed,
        Vec::<i32>::new(),
        "query @@ stored still finds nothing (#1171); when the SQL is fixed this becomes [2]"
    );

    // Every stored value reads back from its domain and opens.
    let row = db
        .query_one(
            "SELECT age::text, balance::text, active::text, ratio::text, score::text, note::text,
                    profile::text
             FROM v4_types WHERE id = 2",
            &[],
        )
        .unwrap();
    let open = |i: usize| -> String { row.get(i) };
    runtime.block_on(async {
        let opened = i32::decrypt_from_with_context(
            serde_json::from_str::<integer::Integer>(&open(0)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened, 7);
        let opened = i64::decrypt_from_with_context(
            serde_json::from_str::<bigint::Bigint>(&open(1)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened, 20);
        let opened = bool::decrypt_from_with_context(
            serde_json::from_str::<boolean::Boolean>(&open(2)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert!(opened);
        let opened = f32::decrypt_from_with_context(
            serde_json::from_str::<real::Real>(&open(3)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened, 0.5);
        let opened = f64::decrypt_from_with_context(
            serde_json::from_str::<double::Double>(&open(4)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened, 0.25);
        let opened = String::decrypt_from_with_context(
            serde_json::from_str::<text::Text>(&open(5)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened, "note");
        let opened = JsonPlaintext::decrypt_from_with_context(
            serde_json::from_str::<json::Json>(&open(6)).unwrap(),
            &cipher,
            column(),
        )
        .await
        .unwrap();
        assert_eq!(opened.value(), &profile());
    });

    // The storage-only JSON domain holds the flat `{v, i, c}` payload and
    // nothing else: a searchable document is refused by the column.
    let searchable = runtime.block_on(async {
        targets::encrypt("JsonSearch", &keyset, &label(), frame("{}").frame())
            .unwrap()
            .await
            .unwrap()
    });
    let err = db
        .execute(
            "INSERT INTO v4_types (id, profile) VALUES (9, $1::text::jsonb::public.eql_v4_json)",
            &[&String::from_utf8(searchable).unwrap()],
        )
        .unwrap_err();
    assert!(
        err.as_db_error().is_some(),
        "the domain's check refuses it: {err}"
    );
    // Nothing inside a storage-only document is queried: containment is
    // blocked, not answered as jsonb over the payload.
    let err = db
        .query("SELECT id FROM v4_types WHERE profile @> profile", &[])
        .unwrap_err();
    let message = err.as_db_error().map(|e| e.message()).unwrap_or_default();
    assert!(
        message.contains("is not supported for public.eql_v4_json"),
        "{message}"
    );

    // A storage-only column has no equality operator: it is blocked, not
    // silently compared as jsonb.
    let err = db
        .query("SELECT id FROM v4_types WHERE age = age", &[])
        .unwrap_err();
    let message = err.as_db_error().map(|e| e.message()).unwrap_or_default();
    assert!(
        message.contains("is not supported for public.eql_v4_integer"),
        "{message}"
    );
}

/// Needs an EQL v4 installation. `=` on each number equality type finds
/// exactly the rows its query names, with `-0.0` and NaN treated as
/// Postgres's own `float8 =` treats them.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_finds_number_equality_rows() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let keyset = cipher.default_keyset();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE v4_number_eq (
            id int PRIMARY KEY,
            age public.eql_v4_integer_eq,
            balance public.eql_v4_bigint_eq,
            ratio public.eql_v4_real_eq,
            score public.eql_v4_double_eq
        );",
    )
    .unwrap();

    let json = |value: &dyn erased::Json| value.to_json();
    let rows = [
        (1, 42, 10i64, 0.5f32, 0.0f64),
        (2, 7, -1, -0.0, f64::NAN),
        (3, 42, i64::MAX, 0.0, -0.0),
    ];
    for (id, age, balance, ratio, score) in rows {
        let stored = runtime.block_on(async {
            (
                age.encrypt_into_with_context::<integer::IntegerEq, _>(&keyset, column())
                    .await
                    .unwrap(),
                balance
                    .encrypt_into_with_context::<bigint::BigintEq, _>(&keyset, column())
                    .await
                    .unwrap(),
                ratio
                    .encrypt_into_with_context::<real::RealEq, _>(&keyset, column())
                    .await
                    .unwrap(),
                score
                    .encrypt_into_with_context::<double::DoubleEq, _>(&keyset, column())
                    .await
                    .unwrap(),
            )
        });
        db.execute(
            "INSERT INTO v4_number_eq VALUES ($1,
                $2::text::jsonb::public.eql_v4_integer_eq,
                $3::text::jsonb::public.eql_v4_bigint_eq,
                $4::text::jsonb::public.eql_v4_real_eq,
                $5::text::jsonb::public.eql_v4_double_eq)",
            &[
                &id,
                &json(&stored.0),
                &json(&stored.1),
                &json(&stored.2),
                &json(&stored.3),
            ],
        )
        .unwrap();
    }

    let mut ids = |column_name: &str, query_domain: &str, query: String| -> Vec<i32> {
        db.query(
            &format!(
                "SELECT id FROM v4_number_eq WHERE {column_name} = $1::text::jsonb::eql_v4.{query_domain} ORDER BY id"
            ),
            &[&query],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
    };
    let q = |stored: Result<String, stack_encrypt::Error>| stored.unwrap();
    let age = |v: i32| {
        q(runtime.block_on(async {
            v.encrypt_into_with_context::<integer::IntegerEqQuery, _>(&keyset, column())
                .await
                .map(|q| json(&q))
        }))
    };
    let balance = |v: i64| {
        q(runtime.block_on(async {
            v.encrypt_into_with_context::<bigint::BigintEqQuery, _>(&keyset, column())
                .await
                .map(|q| json(&q))
        }))
    };
    let ratio = |v: f32| {
        q(runtime.block_on(async {
            v.encrypt_into_with_context::<real::RealEqQuery, _>(&keyset, column())
                .await
                .map(|q| json(&q))
        }))
    };
    let score = |v: f64| {
        q(runtime.block_on(async {
            v.encrypt_into_with_context::<double::DoubleEqQuery, _>(&keyset, column())
                .await
                .map(|q| json(&q))
        }))
    };
    let (age_42, age_8) = (age(42), age(8));
    let (balance_max, balance_0) = (balance(i64::MAX), balance(0));
    let (ratio_zero, ratio_half) = (ratio(0.0), ratio(0.5));
    let (score_neg_zero, score_nan) = (score(-0.0), score(f64::from_bits(0xfff8_0000_0000_beef)));

    assert_eq!(ids("age", "query_integer_eq", age_42), [1, 3]);
    assert_eq!(ids("age", "query_integer_eq", age_8), Vec::<i32>::new());
    assert_eq!(ids("balance", "query_bigint_eq", balance_max), [3]);
    assert_eq!(
        ids("balance", "query_bigint_eq", balance_0),
        Vec::<i32>::new()
    );
    assert_eq!(
        ids("ratio", "query_real_eq", ratio_zero),
        [2, 3],
        "-0.0 = 0.0"
    );
    assert_eq!(ids("ratio", "query_real_eq", ratio_half), [1]);
    assert_eq!(
        ids("score", "query_double_eq", score_neg_zero),
        [1, 3],
        "-0.0 = 0.0"
    );
    assert_eq!(
        ids("score", "query_double_eq", score_nan),
        [2],
        "NaN = NaN, whatever its payload"
    );
}

/// Needs an EQL v4 installation. A `Smallint` stores and reads back, and
/// `=` on a `SmallintEq` column finds the rows its query names, including
/// the extremes of the width.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_and_finds_smallint_rows() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let keyset = cipher.default_keyset();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE v4_smallint (
            id int PRIMARY KEY,
            plain public.eql_v4_smallint,
            searchable public.eql_v4_smallint_eq
        );",
    )
    .unwrap();
    let json = |value: &dyn erased::Json| value.to_json();
    for (id, value) in [(1, i16::MIN), (2, 7i16), (3, i16::MAX), (4, 7)] {
        let (plain, searchable) = runtime.block_on(async {
            (
                value
                    .encrypt_into_with_context::<smallint::Smallint, _>(&keyset, column())
                    .await
                    .unwrap(),
                value
                    .encrypt_into_with_context::<smallint::SmallintEq, _>(&keyset, column())
                    .await
                    .unwrap(),
            )
        });
        db.execute(
            "INSERT INTO v4_smallint VALUES ($1,
                $2::text::jsonb::public.eql_v4_smallint,
                $3::text::jsonb::public.eql_v4_smallint_eq)",
            &[&id, &json(&plain), &json(&searchable)],
        )
        .unwrap();
    }
    let mut ids = |value: i16| -> Vec<i32> {
        let query: smallint::SmallintEqQuery = runtime
            .block_on(async { value.encrypt_into_with_context(&keyset, column()).await })
            .unwrap();
        db.query(
            "SELECT id FROM v4_smallint WHERE searchable = $1::text::jsonb::eql_v4.query_smallint_eq ORDER BY id",
            &[&json(&query)],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
    };
    assert_eq!(ids(7), [2, 4]);
    assert_eq!(ids(i16::MIN), [1]);
    assert_eq!(ids(i16::MAX), [3]);
    assert_eq!(ids(8), Vec::<i32>::new());

    let back: String = db
        .query_one("SELECT plain::text FROM v4_smallint WHERE id = 1", &[])
        .unwrap()
        .get(0);
    let opened = runtime
        .block_on(async {
            i16::decrypt_from_with_context(
                serde_json::from_str::<smallint::Smallint>(&back).unwrap(),
                &cipher,
                column(),
            )
            .await
        })
        .unwrap();
    assert_eq!(opened, i16::MIN);

    // The storage-only column has no equality operator.
    let err = db
        .query("SELECT id FROM v4_smallint WHERE plain = plain", &[])
        .unwrap_err();
    let message = err.as_db_error().map(|e| e.message()).unwrap_or_default();
    assert!(
        message.contains("is not supported for public.eql_v4_smallint"),
        "{message}"
    );
}

/// `fixtures/v4_smallint_rows.json`: `Tally` rows the Go SDK's generated
/// code sealed over the deterministic EQL guest
/// (`TestV4SmallintRowsMatchTheCommittedFixture` writes it).
mod go_tally {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(serde::Deserialize)]
    pub struct Fixture {
        pub seed: String,
        pub table: String,
        pub rows: Vec<Row>,
    }
    #[derive(serde::Deserialize)]
    pub struct Row {
        pub id: i32,
        pub plaintext: Plain,
        pub stored: BTreeMap<String, serde_json::Value>,
    }
    #[derive(serde::Deserialize)]
    pub struct Plain {
        pub small: i16,
        pub tally: i16,
        pub wide: i32,
    }

    /// The committed rows, or the file `EQL_V4_SMALLINT_ROWS` names: CI
    /// points it at rows the Go SDK sealed in the same job, so today's Go
    /// ciphertexts reach Rust, not only the committed ones.
    pub fn fixture() -> Fixture {
        let path = std::env::var_os("EQL_V4_SMALLINT_ROWS").map_or_else(
            || {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("fixtures/v4_smallint_rows.json")
            },
            std::path::PathBuf::from,
        );
        let raw = std::fs::read_to_string(path).expect(
            "fixtures/v4_smallint_rows.json is written by the Go SDK's \
             TestV4SmallintRowsMatchTheCommittedFixture",
        );
        serde_json::from_str(&raw).unwrap()
    }

    /// Open every field of `row` as its v4 type and check it against what
    /// Go sealed. The `int32` field `wide` was sealed at 16 bits, so it
    /// opens as an `i16` here.
    pub async fn open_row(
        cipher: &stack_encrypt::StackCipher<stack_kms::DeterministicSource>,
        row: &Row,
    ) {
        let column = |name: &str| Identifier::for_column("profiles", name).unwrap();
        let parsed = |name: &str| row.stored[name].clone();
        let small = i16::decrypt_from_with_context(
            serde_json::from_value::<smallint::Smallint>(parsed("small")).unwrap(),
            cipher,
            column("small"),
        )
        .await
        .unwrap();
        assert_eq!(small, row.plaintext.small, "row {} small", row.id);
        let tally = i16::decrypt_from_with_context(
            serde_json::from_value::<smallint::SmallintEq>(parsed("tally")).unwrap(),
            cipher,
            column("tally"),
        )
        .await
        .unwrap();
        assert_eq!(tally, row.plaintext.tally, "row {} tally", row.id);
        let wide = i16::decrypt_from_with_context(
            serde_json::from_value::<smallint::SmallintEq>(parsed("wide")).unwrap(),
            cipher,
            column("wide"),
        )
        .await
        .unwrap();
        assert_eq!(i32::from(wide), row.plaintext.wide, "row {} wide", row.id);
    }
}

/// What the Go SDK sealed as `Smallint` and `SmallintEq` parses as each
/// type and opens in Rust, at 16 bits, field by field.
#[tokio::test]
async fn smallint_rows_the_go_sdk_sealed_open_in_rust() {
    let fixture = go_tally::fixture();
    assert_eq!(fixture.table, "profiles");
    assert!(fixture.rows.len() > 1);
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &fixture.rows {
        go_tally::open_row(&cipher, row).await;
    }
}

mod go_settings {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(serde::Deserialize)]
    pub struct Fixture {
        pub seed: String,
        pub table: String,
        pub rows: Vec<Row>,
    }
    #[derive(serde::Deserialize)]
    pub struct Row {
        pub id: i32,
        /// Each document as the Go test wrote it: `raw` and `labels`
        /// always, `prefs` only where the row has them.
        pub plaintext: BTreeMap<String, serde_json::Value>,
        pub stored: BTreeMap<String, serde_json::Value>,
    }

    fn read(path: std::path::PathBuf) -> Fixture {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        serde_json::from_str(&raw).unwrap()
    }

    /// The committed rows, or the file `EQL_V4_JSON_ROWS` names: CI points
    /// it at rows the Go SDK sealed in the same job, so today's Go
    /// ciphertexts reach Rust, not only the committed ones.
    pub fn fixture() -> Fixture {
        read(std::env::var_os("EQL_V4_JSON_ROWS").map_or_else(
            || {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("fixtures/v4_json_rows.json")
            },
            std::path::PathBuf::from,
        ))
    }

    /// The frozen rows. No variable redirects this: the file is the test.
    pub fn frozen() -> Fixture {
        read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures/stored_v4_json_rows_v1.json"),
        )
    }

    /// Open every document of `row` as the storage-only `Json` type, under
    /// the column it was stored under, and check it against what Go sealed.
    /// A document Go did not store (nil preferences, SQL `NULL`) has no
    /// stored value and no plaintext.
    pub async fn open_row(
        cipher: &stack_encrypt::StackCipher<stack_kms::DeterministicSource>,
        row: &Row,
    ) {
        assert!(
            row.stored.contains_key("raw") && row.stored.contains_key("labels"),
            "row {}: the required documents are stored",
            row.id
        );
        assert_eq!(
            row.stored.keys().collect::<Vec<_>>(),
            row.plaintext.keys().collect::<Vec<_>>(),
            "row {}: a document is stored exactly where the row has one",
            row.id
        );
        for (name, stored) in &row.stored {
            let stored: json::Json = serde_json::from_value(stored.clone())
                .unwrap_or_else(|error| panic!("row {} {name}: {error}", row.id));
            let column = Identifier::for_column("settings", name.as_str()).unwrap();
            let opened = JsonPlaintext::decrypt_from_with_context(stored, cipher, column)
                .await
                .unwrap();
            assert_eq!(
                opened.value(),
                &row.plaintext[name],
                "row {} {name}",
                row.id
            );
        }
    }
}

/// What the Go SDK sealed as the storage-only `Json` type parses as it and
/// opens in Rust, document by document: a raw document, one of a Go type,
/// and a map.
#[tokio::test]
async fn json_rows_the_go_sdk_sealed_open_in_rust() {
    let fixture = go_settings::fixture();
    assert_eq!(fixture.table, "settings");
    assert!(fixture.rows.len() > 1);
    assert!(
        fixture
            .rows
            .iter()
            .any(|row| !row.stored.contains_key("prefs")),
        "one row stores no preferences"
    );
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &fixture.rows {
        go_settings::open_row(&cipher, row).await;
    }
}

/// The frozen `Json` rows, in the v1 stored format, still parse and open.
/// Unlike `v4_json_rows.json` this file is never regenerated, so a change
/// that breaks stored documents fails here.
#[tokio::test]
async fn frozen_json_rows_the_go_sdk_stored_still_open() {
    let fixture = go_settings::frozen();
    assert_eq!(fixture.table, "settings");
    assert!(!fixture.rows.is_empty());
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &fixture.rows {
        go_settings::open_row(&cipher, row).await;
    }
}

/// Each stored value's `c` with its `stack-encrypt:1:` prefix replaced by
/// `rc:1:`, in memory: the committed file does not change.
fn under_the_rc_prefix(stored: &mut std::collections::BTreeMap<String, serde_json::Value>) {
    for (name, value) in stored.iter_mut() {
        let c = value["c"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: a stored value has a `c`"));
        let body = c
            .strip_prefix("stack-encrypt:1:")
            .unwrap_or_else(|| panic!("{name}: the frozen rows carry the old prefix"));
        value["c"] = serde_json::Value::String(format!("rc:1:{body}"));
    }
}

/// The frozen `Json` rows open the same when each `c` carries `rc:1:`.
#[tokio::test]
async fn frozen_json_rows_open_under_the_rc_prefix() {
    let mut fixture = go_settings::frozen();
    assert!(!fixture.rows.is_empty());
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &mut fixture.rows {
        under_the_rc_prefix(&mut row.stored);
        go_settings::open_row(&cipher, row).await;
    }
}

/// The Go-sealed smallint rows in PostgreSQL: each value passes its domain
/// check, and `=` with the fixture's `SmallintEq` query (which the Go SDK's
/// test derives byte for byte) finds the rows holding that value.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_and_queries_smallint_rows_the_go_sdk_sealed() {
    let fixture = go_tally::fixture();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE go_tallies (
            id int PRIMARY KEY,
            small public.eql_v4_smallint,
            tally public.eql_v4_smallint_eq,
            wide public.eql_v4_smallint_eq
        );",
    )
    .unwrap();
    for row in &fixture.rows {
        let v = |column: &str| row.stored[column].to_string();
        db.execute(
            "INSERT INTO go_tallies VALUES ($1,
                $2::text::jsonb::public.eql_v4_smallint,
                $3::text::jsonb::public.eql_v4_smallint_eq,
                $4::text::jsonb::public.eql_v4_smallint_eq)",
            &[&row.id, &v("small"), &v("tally"), &v("wide")],
        )
        .unwrap();
    }
    let queries: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/v4_queries.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let plaintext = queries["tally"]["plaintext"].as_i64().unwrap();
    let expected: Vec<i32> = fixture
        .rows
        .iter()
        .filter(|r| i64::from(r.plaintext.tally) == plaintext)
        .map(|r| r.id)
        .collect();
    assert!(
        !expected.is_empty() && expected.len() < fixture.rows.len(),
        "the fixture splits the rows"
    );
    let ids: Vec<i32> = db
        .query(
            "SELECT id FROM go_tallies WHERE tally = $1::text::jsonb::eql_v4.query_smallint_eq ORDER BY id",
            &[&queries["tally"]["query"].as_str().unwrap()],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(ids, expected, "= over Go-sealed tally");
}

/// A stored value's JSON text, for binding as `$n::text::jsonb`.
mod erased {
    pub trait Json {
        fn to_json(&self) -> String;
    }
    impl<T: serde::Serialize> Json for T {
        fn to_json(&self) -> String {
            serde_json::to_string(self).unwrap()
        }
    }
}

/// `fixtures/v4_queries.json`: the query operands the Rust dispatch derives
/// for one value of each v4 type that answers a query, under the key source
/// every test in the repository derives terms under (`FakeDataKeySource`'s
/// index key, keyset nil). The Go SDK's hermetic test derives the same
/// queries through generated code over the deterministic guest build, whose
/// index key is the same, and asserts the bytes are equal: a Go field typed
/// `encrypt_into=TextMatch` runs this plan and no other. Regenerate with
/// `EQL_UPDATE_FIXTURES=1`; the bytes must not change otherwise.
#[tokio::test]
async fn the_v4_query_fixture_is_what_the_dispatch_derives() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let query = |name: &'static str, column: &'static str, value: OwnedFrame| {
        let keyset = &keyset;
        async move {
            let label = Label::new(["profiles", column]).unwrap();
            let bytes =
                targets::query(name, &common::index_of(name), keyset, &label, value.frame())
                    .unwrap()
                    .await
                    .unwrap();
            String::from_utf8(bytes).unwrap()
        }
    };
    let fixture = serde_json::json!({
        "_comment": "The v4 query operands eql-bindings derives for each plaintext under FakeDataKeySource's index key (keyset nil), read by the Go SDK's hermetic test; regenerate with EQL_UPDATE_FIXTURES=1, do not edit. After regenerating, run pnpm run code:fix.",
        "table": "profiles",
        "name": {
            "plaintext": "alice",
            "query": query("TextMatch", "name", frame("alice")).await,
        },
        "age": {
            "plaintext": 42,
            "query": query("IntegerEq", "age", frame::<i32>(42)).await,
        },
        "rank": {
            "plaintext": 7,
            "query": query("BigintEq", "rank", frame::<i64>(7)).await,
        },
        "weight": {
            "plaintext": 1.5,
            "query": query("RealEq", "weight", frame::<f32>(1.5)).await,
        },
        "price": {
            "plaintext": 9.75,
            "query": query("DoubleEq", "price", frame::<f64>(9.75)).await,
        },
        "email": {
            "plaintext": "alice@example.com",
            "query": query("TextEq", "email", frame("alice@example.com")).await,
        },
        "tally": {
            "plaintext": -12,
            "query": query("SmallintEq", "tally", frame::<i16>(-12)).await,
        },
    });
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/v4_queries.json");
    let rendered = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if std::env::var_os("EQL_UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    // Parsed, not as text: the file is committed as Biome formats it.
    let committed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .expect("fixtures/v4_queries.json is committed; EQL_UPDATE_FIXTURES=1 writes it"),
    )
    .expect("the fixture is JSON");
    assert_eq!(
        committed, fixture,
        "the committed fixture is what the dispatch derives today"
    );
}

/// `fixtures/v4_rows.json`: `Profile` rows the Go SDK's generated code sealed
/// over the deterministic EQL guest (`TestV4RowsMatchTheCommittedFixture` in
/// languages/golang/encrypt writes it). The guest derives its keys with
/// stack-kms's `DeterministicSource`, so a cipher over the same seed opens
/// what Go sealed.
mod go_rows {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Fixture {
        /// Who wrote the file, in prose.
        #[serde(rename = "_comment", default, skip_serializing_if = "String::is_empty")]
        pub comment: String,
        /// Who sealed the rows, on the rows the exchange hands to the other
        /// runner only; the committed fixtures carry none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub producer: Option<Producer>,
        pub seed: String,
        pub table: String,
        pub rows: Vec<Row>,
    }
    /// Who sealed an exchanged rows file: the SDK and its version, the
    /// backend and engine it ran, and the EQL schema the rows are stored
    /// as. The Go SDK writes and reads the same fields.
    #[derive(serde::Deserialize, serde::Serialize, Debug)]
    #[serde(deny_unknown_fields)]
    pub struct Producer {
        pub language: String,
        pub sdk: String,
        pub sdk_version: String,
        pub backend: String,
        pub engine: Engine,
        pub schema: String,
    }

    #[derive(serde::Deserialize, serde::Serialize, Debug)]
    #[serde(deny_unknown_fields)]
    pub struct Engine {
        pub name: String,
        pub version: Option<String>,
        pub guest_sha256: Option<String>,
    }

    #[derive(serde::Deserialize, serde::Serialize)]
    pub struct Row {
        pub id: i32,
        pub plaintext: Plain,
        pub stored: BTreeMap<String, serde_json::Value>,
    }
    #[derive(serde::Deserialize, serde::Serialize, Clone)]
    pub struct Plain {
        pub visits: i32,
        pub balance: i64,
        pub active: bool,
        pub ratio: f32,
        pub score: f64,
        pub note: String,
        pub name: String,
        pub age: i32,
        pub rank: i64,
        pub weight: f32,
        pub price: f64,
        pub email: String,
    }

    /// The committed rows, or the file `EQL_V4_ROWS` names: CI points it at
    /// rows the Go SDK sealed in the same job, so today's Go ciphertexts
    /// reach Rust, not only the committed ones.
    pub fn fixture() -> Fixture {
        std::env::var_os("EQL_V4_ROWS").map_or_else(committed, |path| read(path.into()))
    }

    /// The committed rows, whatever `EQL_V4_ROWS` names: the seed and the
    /// plaintexts this suite seals for the Go SDK come from here.
    pub fn committed() -> Fixture {
        read(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/v4_rows.json"))
    }

    fn read(path: std::path::PathBuf) -> Fixture {
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; fixtures/v4_rows.json is written by the Go SDK's TestV4RowsMatchTheCommittedFixture",
                path.display()
            )
        });
        serde_json::from_str(&raw).unwrap()
    }

    /// Every column of `plaintext` sealed by this crate's typed targets,
    /// in the shape the Go SDK's generated code stores: the other direction
    /// of the exchange `open_row` reads.
    pub async fn seal_row(
        cipher: &stack_encrypt::StackCipher<stack_kms::DeterministicSource>,
        id: i32,
        p: &Plain,
    ) -> Row {
        let keyset = cipher.default_keyset();
        let mut stored = BTreeMap::new();
        macro_rules! seal {
            ($name:literal, $ty:ty, $value:expr) => {{
                let sealed: $ty = $value
                    .encrypt_into_with_context(&keyset, column($name))
                    .await
                    .unwrap_or_else(|e| panic!("row {id} {}: {e}", $name));
                stored.insert($name.to_owned(), serde_json::to_value(&sealed).unwrap());
            }};
        }
        seal!("visits", integer::Integer, p.visits);
        seal!("balance", bigint::Bigint, p.balance);
        seal!("active", boolean::Boolean, p.active);
        seal!("ratio", real::Real, p.ratio);
        seal!("score", double::Double, p.score);
        seal!("note", text::Text, p.note.clone());
        seal!("name", text::TextMatch, p.name.clone());
        seal!("age", integer::IntegerEq, p.age);
        seal!("rank", bigint::BigintEq, p.rank);
        seal!("weight", real::RealEq, p.weight);
        seal!("price", double::DoubleEq, p.price);
        seal!("email", text::TextEq, p.email.clone());
        Row {
            id,
            plaintext: p.clone(),
            stored,
        }
    }

    /// Query semantics, not ciphertext bytes: the `hm` stored for each
    /// equality column of `row` is the one this crate's typed equality
    /// query derives for the row's plaintext, under the column's context.
    pub async fn check_eq_terms(
        cipher: &stack_encrypt::StackCipher<stack_kms::DeterministicSource>,
        row: &Row,
    ) {
        let keyset = cipher.default_keyset();
        let p = &row.plaintext;
        macro_rules! eq {
            ($name:literal, $query:ty, $value:expr) => {{
                let query: $query = $value
                    .encrypt_into_with_context(&keyset, column($name))
                    .await
                    .unwrap_or_else(|e| panic!("row {} {}: {e}", row.id, $name));
                assert_eq!(
                    serde_json::to_value(&query).unwrap()["hm"],
                    row.stored[$name]["hm"],
                    "row {} {}: the stored hm is the query's",
                    row.id,
                    $name
                );
            }};
        }
        eq!("age", integer::IntegerEqQuery, p.age);
        eq!("rank", bigint::BigintEqQuery, p.rank);
        eq!("weight", real::RealEqQuery, p.weight);
        eq!("price", double::DoubleEqQuery, p.price);
        eq!("email", text::TextEqQuery, p.email.clone());
    }

    /// `fixtures/stored_v4_rows_v1.json`: rows the Go SDK stored with the
    /// next build. Frozen: nothing writes it, and no variable redirects it.
    pub fn frozen() -> Fixture {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/stored_v4_rows_v1.json");
        let raw =
            std::fs::read_to_string(path).expect("fixtures/stored_v4_rows_v1.json is committed");
        serde_json::from_str(&raw).unwrap()
    }

    pub async fn cipher(seed: &str) -> stack_encrypt::StackCipher<stack_kms::DeterministicSource> {
        let seed: [u8; 32] = seed.as_bytes().try_into().expect("a 32-byte seed");
        stack_encrypt::StackCipher::builder()
            .kms(stack_kms::DeterministicSource::new(seed))
            .init()
            .await
            .unwrap()
    }

    pub fn column(name: &str) -> NonEmpty<Identifier> {
        Identifier::for_column("profiles", name).unwrap()
    }

    /// The stored value under `column`, parsed as its v4 type: the shape, the
    /// version and the terms the Go code wrote.
    pub fn parsed<T: DeserializeOwned>(row: &Row, column: &str) -> T {
        serde_json::from_value(row.stored[column].clone())
            .unwrap_or_else(|e| panic!("row {} {column}: {e}", row.id))
    }

    /// Open every field of `row` and check it against the plaintext Go
    /// sealed.
    pub async fn open_row(
        cipher: &stack_encrypt::StackCipher<stack_kms::DeterministicSource>,
        row: &Row,
    ) {
        let p = &row.plaintext;
        let visits = i32::decrypt_from_with_context(
            parsed::<integer::Integer>(row, "visits"),
            cipher,
            column("visits"),
        )
        .await
        .unwrap();
        assert_eq!(visits, p.visits);
        let balance = i64::decrypt_from_with_context(
            parsed::<bigint::Bigint>(row, "balance"),
            cipher,
            column("balance"),
        )
        .await
        .unwrap();
        assert_eq!(balance, p.balance);
        let active = bool::decrypt_from_with_context(
            parsed::<boolean::Boolean>(row, "active"),
            cipher,
            column("active"),
        )
        .await
        .unwrap();
        assert_eq!(active, p.active);
        let ratio = f32::decrypt_from_with_context(
            parsed::<real::Real>(row, "ratio"),
            cipher,
            column("ratio"),
        )
        .await
        .unwrap();
        assert_eq!(ratio.to_bits(), p.ratio.to_bits());
        let score = f64::decrypt_from_with_context(
            parsed::<double::Double>(row, "score"),
            cipher,
            column("score"),
        )
        .await
        .unwrap();
        assert_eq!(score.to_bits(), p.score.to_bits());
        let note = String::decrypt_from_with_context(
            parsed::<text::Text>(row, "note"),
            cipher,
            column("note"),
        )
        .await
        .unwrap();
        assert_eq!(note, p.note);
        let name = String::decrypt_from_with_context(
            parsed::<text::TextMatch>(row, "name"),
            cipher,
            column("name"),
        )
        .await
        .unwrap();
        assert_eq!(name, p.name);
        let age = i32::decrypt_from_with_context(
            parsed::<integer::IntegerEq>(row, "age"),
            cipher,
            column("age"),
        )
        .await
        .unwrap();
        assert_eq!(age, p.age);
        let rank = i64::decrypt_from_with_context(
            parsed::<bigint::BigintEq>(row, "rank"),
            cipher,
            column("rank"),
        )
        .await
        .unwrap();
        assert_eq!(rank, p.rank);
        let weight = f32::decrypt_from_with_context(
            parsed::<real::RealEq>(row, "weight"),
            cipher,
            column("weight"),
        )
        .await
        .unwrap();
        assert_eq!(weight.to_bits(), p.weight.to_bits());
        let price = f64::decrypt_from_with_context(
            parsed::<double::DoubleEq>(row, "price"),
            cipher,
            column("price"),
        )
        .await
        .unwrap();
        assert_eq!(price.to_bits(), p.price.to_bits());
        let email = String::decrypt_from_with_context(
            parsed::<text::TextEq>(row, "email"),
            cipher,
            column("email"),
        )
        .await
        .unwrap();
        assert_eq!(email, p.email);
    }
}

/// What the Go SDK sealed parses as each v4 type and opens in Rust, field by
/// field, under the column it was stored under, and each equality column's
/// stored `hm` is the term the typed query derives here.
#[tokio::test]
async fn rows_the_go_sdk_sealed_open_in_rust() {
    let fixture = go_rows::fixture();
    assert_eq!(fixture.table, "profiles");
    assert!(!fixture.rows.is_empty());
    // Rows handed over by the exchange say who sealed them, and a misrouted
    // file, this suite's own rows included, is refused. The committed
    // fixture carries no producer.
    if std::env::var_os("EQL_V4_ROWS").is_some() {
        let producer = fixture
            .producer
            .as_ref()
            .expect("the rows name their producer");
        assert!(
            producer.language == "go"
                && producer.backend == "wasi"
                && !producer.sdk.is_empty()
                && !producer.sdk_version.is_empty()
                && producer.engine.name == "stack-encrypt"
                && producer.engine.guest_sha256.is_some()
                && producer.schema == "eql_v4",
            "the rows are not the Go SDK's: {producer:?}"
        );
    }
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &fixture.rows {
        go_rows::open_row(&cipher, row).await;
        go_rows::check_eq_terms(&cipher, row).await;
    }
}

/// The other direction of the fresh exchange: the committed fixture's
/// plaintexts, sealed here by the typed targets under its seed, in the
/// shape the Go SDK's generated code stores. They open here; and when
/// `EQL_V4_RUST_ROWS_OUT` names a file they are written to it, for the Go
/// SDK's `TestV4RowsTheRustSuiteSealedOpenInGo` to open through its
/// generated code. The exchange task sets the variable; nothing frozen is
/// read through it or written.
#[tokio::test]
async fn rows_rust_seals_open_in_the_go_sdk() {
    let committed = go_rows::committed();
    assert_eq!(committed.table, "profiles");
    assert!(committed.rows.len() > 1);
    let cipher = go_rows::cipher(&committed.seed).await;
    let mut fresh = go_rows::Fixture {
        comment: format!(
            "Profile rows sealed by eql-bindings {} over stack-encrypt {} with the seed below, for the Go SDK to open. Written by the exchange task; never committed.",
            locked_version("eql-bindings"),
            locked_version("stack-encrypt"),
        ),
        producer: Some(go_rows::Producer {
            language: "rust".into(),
            sdk: "eql-bindings".into(),
            sdk_version: locked_version("eql-bindings"),
            backend: "native".into(),
            engine: go_rows::Engine {
                name: "stack-encrypt".into(),
                version: Some(locked_version("stack-encrypt")),
                guest_sha256: None,
            },
            schema: "eql_v4".into(),
        }),
        seed: committed.seed.clone(),
        table: committed.table.clone(),
        rows: Vec::new(),
    };
    for row in &committed.rows {
        fresh
            .rows
            .push(go_rows::seal_row(&cipher, row.id, &row.plaintext).await);
    }
    for row in &fresh.rows {
        assert_eq!(row.stored.len(), 12, "row {}: every column", row.id);
        go_rows::open_row(&cipher, row).await;
    }
    if let Some(path) = std::env::var_os("EQL_V4_RUST_ROWS_OUT") {
        std::fs::write(path, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
    }
}

/// The version of `package` this crate's tests resolve, from the workspace
/// lockfile: the binding and engine the exchange artifacts record.
fn locked_version(package: &str) -> String {
    let lock = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock"),
    )
    .expect("the EQL workspace lockfile");
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == format!("name = \"{package}\"") {
            let version = lines.next().expect("a version follows the name");
            return version
                .strip_prefix("version = \"")
                .and_then(|v| v.strip_suffix('"'))
                .expect("version = \"..\"")
                .to_owned();
        }
    }
    panic!("{package} is in the EQL workspace lockfile")
}

/// The frozen rows the Go SDK stored with the next build still parse as each
/// v4 type and open, field by field. Unlike `v4_rows.json` this file is never
/// regenerated, so a change that breaks stored rows fails here.
#[tokio::test]
async fn frozen_rows_the_go_sdk_stored_still_open() {
    let fixture = go_rows::frozen();
    assert_eq!(fixture.table, "profiles");
    assert!(!fixture.rows.is_empty());
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &fixture.rows {
        go_rows::open_row(&cipher, row).await;
    }
}

/// The frozen rows open to the same plaintexts when each `c` carries
/// `rc:1:`, field by field.
#[tokio::test]
async fn frozen_rows_open_under_the_rc_prefix() {
    let mut fixture = go_rows::frozen();
    assert!(!fixture.rows.is_empty());
    let cipher = go_rows::cipher(&fixture.seed).await;
    for row in &mut fixture.rows {
        under_the_rc_prefix(&mut row.stored);
        go_rows::open_row(&cipher, row).await;
    }
}

/// The Go-sealed rows in PostgreSQL: each value passes its `eql_v4_*` domain
/// check, `@@` and `=` find the rows with the fixture's query operands (which
/// the Go SDK's test derives byte for byte), and what comes back out still
/// opens.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_and_queries_rows_the_go_sdk_sealed() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fixture = go_rows::fixture();
    let cipher = runtime.block_on(go_rows::cipher(&fixture.seed));
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE go_profiles (
            id int PRIMARY KEY,
            visits public.eql_v4_integer,
            balance public.eql_v4_bigint,
            active public.eql_v4_boolean,
            ratio public.eql_v4_real,
            score public.eql_v4_double,
            note public.eql_v4_text,
            name public.eql_v4_text_match,
            age public.eql_v4_integer_eq,
            rank public.eql_v4_bigint_eq,
            weight public.eql_v4_real_eq,
            price public.eql_v4_double_eq,
            email public.eql_v4_text_eq
        );",
    )
    .unwrap();
    for row in &fixture.rows {
        let v = |column: &str| row.stored[column].to_string();
        db.execute(
            "INSERT INTO go_profiles VALUES ($1,
                $2::text::jsonb::public.eql_v4_integer,
                $3::text::jsonb::public.eql_v4_bigint,
                $4::text::jsonb::public.eql_v4_boolean,
                $5::text::jsonb::public.eql_v4_real,
                $6::text::jsonb::public.eql_v4_double,
                $7::text::jsonb::public.eql_v4_text,
                $8::text::jsonb::public.eql_v4_text_match,
                $9::text::jsonb::public.eql_v4_integer_eq,
                $10::text::jsonb::public.eql_v4_bigint_eq,
                $11::text::jsonb::public.eql_v4_real_eq,
                $12::text::jsonb::public.eql_v4_double_eq,
                $13::text::jsonb::public.eql_v4_text_eq)",
            &[
                &row.id,
                &v("visits"),
                &v("balance"),
                &v("active"),
                &v("ratio"),
                &v("score"),
                &v("note"),
                &v("name"),
                &v("age"),
                &v("rank"),
                &v("weight"),
                &v("price"),
                &v("email"),
            ],
        )
        .unwrap();
    }

    let queries: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/v4_queries.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let needle = queries["name"]["plaintext"].as_str().unwrap();
    let ids: Vec<i32> = db
        .query(
            "SELECT id FROM go_profiles WHERE name @@ $1::text::jsonb::eql_v4.query_text_match ORDER BY id",
            &[&queries["name"]["query"].as_str().unwrap()],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    // `@@` folds case, so the expectation does too. It is exact only because
    // no committed row's filter covers the needle's bits by chance: a Bloom
    // filter may, and a regenerated fixture that turns one up fails here
    // against a correct database.
    let needle_folded = needle.to_lowercase();
    let expected: Vec<i32> = fixture
        .rows
        .iter()
        .filter(|r| r.plaintext.name.to_lowercase().contains(&needle_folded))
        .map(|r| r.id)
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(ids, expected, "@@ {needle:?} over Go-sealed names");

    // `=` on each equality column, against the rows whose plaintext equals
    // the query's.
    let equal = |column_name: &str, query_domain: &str, holds: &dyn Fn(&go_rows::Plain) -> bool| {
        let expected: Vec<i32> = fixture
            .rows
            .iter()
            .filter(|r| holds(&r.plaintext))
            .map(|r| r.id)
            .collect();
        assert!(!expected.is_empty(), "{column_name}: a row matches");
        (expected, column_name.to_owned(), query_domain.to_owned())
    };
    let plain = |key: &str| queries[key]["plaintext"].clone();
    let checks = [
        equal("age", "query_integer_eq", &|p| {
            serde_json::json!(p.age) == plain("age")
        }),
        equal("rank", "query_bigint_eq", &|p| {
            serde_json::json!(p.rank) == plain("rank")
        }),
        equal("weight", "query_real_eq", &|p| {
            f64::from(p.weight) == plain("weight").as_f64().unwrap()
        }),
        equal("price", "query_double_eq", &|p| {
            p.price == plain("price").as_f64().unwrap()
        }),
        equal("email", "query_text_eq", &|p| {
            serde_json::json!(p.email) == plain("email")
        }),
    ];
    for (expected, column_name, query_domain) in checks {
        let ids: Vec<i32> = db
            .query(
                &format!(
                    "SELECT id FROM go_profiles WHERE {column_name} = $1::text::jsonb::eql_v4.{query_domain} ORDER BY id"
                ),
                &[&queries[column_name.as_str()]["query"].as_str().unwrap()],
            )
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(ids, expected, "= over Go-sealed {column_name}");
    }

    // Read back from the domains and open again.
    for row in &fixture.rows {
        let back = db
            .query_one(
                "SELECT (to_jsonb(p) - 'id')::text FROM go_profiles p WHERE id = $1",
                &[&row.id],
            )
            .unwrap();
        let stored: String = back.get(0);
        let round_tripped = go_rows::Row {
            id: row.id,
            plaintext: row.plaintext.clone(),
            stored: serde_json::from_str(&stored).unwrap(),
        };
        runtime.block_on(go_rows::open_row(&cipher, &round_tripped));
    }
}

/// A second frame of the same bytes. A frame is not `Clone`.
fn again(frame: &OwnedFrame) -> OwnedFrame {
    let mut buffer = stack_encrypt::Buffer::new();
    buffer.extend_from_slice(frame.frame().as_bytes());
    OwnedFrame::from_buffer(buffer).unwrap()
}
