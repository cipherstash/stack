//! Tests of the crate's encrypt and decrypt against the engine's typed
//! Rust API. Each side decrypts the other's ciphertexts. So the tests show
//! that the crate writes the engine's bytes, for every type.

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};

use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::dynamic::ValueKind;
use stack_encrypt::json::JsonPlaintext;
use stack_encrypt::kms::{
    DataKey, DataKeySource, DataKeyWithTag, DeterministicSource, Error, GenerateKeyPayload,
    IdentifiedBy, IndexKey, IndexKeySource, KeySourceKind, OwnIdentity, RetrieveKeyPayload,
    UnverifiedContext,
};
use stack_encrypt::value::{Decimal, Timestamp, Uuid as EngineUuid};
use stack_encrypt::{Encrypt, StackCipher};
use uuid::Uuid;

use crate::cipher::{open_in, seal, unseal, Confined, Engine, Sealable};
use crate::ciphertext::{Ciphertext, Declared, Opened};

const SEED: [u8; 32] = [7; 32];

async fn engine() -> StackCipher<DeterministicSource> {
    StackCipher::builder()
        .kms(DeterministicSource::new(SEED))
        .init()
        .await
        .unwrap()
}

/// One value to encrypt with no declared kind, as `keyset.encrypt` reads
/// any value but a `Json`.
fn one<P: Encrypt>(value: P) -> Sealable {
    Sealable {
        value: OwnedFrame::of(value).unwrap(),
        kind: None,
    }
}

/// A document to encrypt, as `keyset.encrypt(json(..))` passes it: its JSON
/// text, declared as `json`.
fn document(text: &str) -> Sealable {
    Sealable {
        value: crate::json::text_frame(text.as_bytes()).unwrap(),
        kind: Some(Declared::plain(ValueKind::Json)),
    }
}

/// Encrypts `values` through the crate, with the test keys.
async fn sdk_seal(values: Vec<Sealable>) -> Vec<stack_encrypt::Ciphertext> {
    seal(&engine().await.default_keyset(), values)
        .await
        .unwrap()
}

/// Decrypts `sealed` through the crate, with the test keys.
async fn sdk_open(sealed: stack_encrypt::Ciphertext) -> OwnedFrame {
    unseal(&engine().await, vec![sealed])
        .await
        .unwrap()
        .remove(0)
}

#[tokio::test]
async fn the_engine_opens_what_the_sdk_sealed() {
    let keyset = engine().await;
    let keyset = keyset.default_keyset();
    let sealed = sdk_seal(vec![one("from the sdk"), one(42i8), one(1.5f64)]).await;
    let mut sealed = sealed.into_iter();
    let text: String = keyset.decrypt(sealed.next().unwrap()).await.unwrap();
    // The value bridge reads a `bigint` at its narrowest width. The engine
    // decrypts it at any width that fits it.
    let int: i64 = keyset.decrypt(sealed.next().unwrap()).await.unwrap();
    let float: f64 = keyset.decrypt(sealed.next().unwrap()).await.unwrap();
    assert_eq!((text.as_str(), int, float), ("from the sdk", 42, 1.5));
}

#[tokio::test]
async fn the_sdk_opens_what_the_engine_sealed_of_every_type() {
    let cipher = engine().await;
    let keyset = cipher.default_keyset();
    let timestamp = Timestamp::new(
        "2026-11-23T01:02:03.000000001Z"
            .parse::<jiff::Timestamp>()
            .unwrap(),
    )
    .unwrap();
    let decimal = Decimal::new(rust_decimal::Decimal::new(150, 2));
    let timestamp_frame = OwnedFrame::of(&timestamp).unwrap();
    let decimal_frame = OwnedFrame::of(&decimal).unwrap();
    let id = EngineUuid::new(Uuid::from_u128(0x123e_4567_e89b_12d3_a456_4266_1417_4000));
    let uuid_frame = OwnedFrame::of(&id).unwrap();
    assert_eq!(uuid_frame.frame().kind(), Some(ValueKind::Uuid));
    let cases: Vec<(stack_encrypt::Ciphertext, OwnedFrame)> = vec![
        (
            keyset.encrypt("text".to_owned()).await.unwrap(),
            OwnedFrame::of("text").unwrap(),
        ),
        (
            keyset.encrypt(-7i64).await.unwrap(),
            OwnedFrame::of(-7i64).unwrap(),
        ),
        (
            keyset.encrypt(u64::MAX).await.unwrap(),
            OwnedFrame::of(u64::MAX).unwrap(),
        ),
        (
            keyset.encrypt(vec![0u8, 255]).await.unwrap(),
            OwnedFrame::of(vec![0u8, 255]).unwrap(),
        ),
        (keyset.encrypt(timestamp).await.unwrap(), timestamp_frame),
        (keyset.encrypt(decimal).await.unwrap(), decimal_frame),
        (keyset.encrypt(id).await.unwrap(), uuid_frame),
    ];
    for (sealed, expected) in cases {
        let stored = stack_encrypt::Ciphertext::from_bytes(&sealed.to_bytes()).unwrap();
        assert_eq!(sdk_open(stored).await.frame(), expected.frame());
    }
}

/// The engine decrypts a UUID that the SDK encrypted. The ciphertext is
/// read back from its stored bytes. The engine decrypts it as the engine's
/// own UUID type. The other direction is a case of the test above.
#[tokio::test]
async fn the_engine_opens_a_uuid_the_sdk_sealed_from_its_stored_bytes() {
    let id = Uuid::from_u128(0x123e_4567_e89b_12d3_a456_4266_1417_4000);
    let sealed = sdk_seal(vec![one(EngineUuid::new(id))]).await.remove(0);
    let stored = stack_encrypt::Ciphertext::from_bytes(&sealed.to_bytes()).unwrap();
    let opened: EngineUuid = engine()
        .await
        .default_keyset()
        .decrypt(stored)
        .await
        .unwrap();
    assert_eq!(opened.to_uuid(), id);
}

#[tokio::test]
async fn a_json_document_the_engine_sealed_opens_as_that_document() {
    let document = JsonPlaintext::from(serde_json::json!({"id": u64::MAX, "n": 5}));
    let sealed = engine()
        .await
        .default_keyset()
        .encrypt(document)
        .await
        .unwrap();
    let ciphertext = Ciphertext::new(sealed.clone(), Some(Declared::plain(ValueKind::Json)));
    let Opened::Document(opened) = ciphertext.opened(sdk_open(sealed).await).unwrap() else {
        panic!("a ciphertext read as JSON opens as a document");
    };
    assert_eq!(opened.value(), &serde_json::json!({"id": u64::MAX, "n": 5}));
}

/// Encrypts a document through the crate. `text` is the document's JSON
/// text. `keyset.encrypt(json(..))` does the same, after the bridge has
/// written the text.
async fn sdk_seal_json(text: &str) -> stack_encrypt::Ciphertext {
    sdk_seal(vec![document(text)]).await.remove(0)
}

#[tokio::test]
async fn a_json_document_the_sdk_sealed_is_the_engines_json_plaintext() {
    let sealed = sdk_seal_json(r#"{"name":"Ada","age":36,"big":18446744073709551615}"#).await;
    let opened: JsonPlaintext = engine()
        .await
        .default_keyset()
        .decrypt(sealed)
        .await
        .unwrap();
    assert_eq!(
        opened.value(),
        &serde_json::json!({"name": "Ada", "age": 36, "big": u64::MAX})
    );
}

#[tokio::test]
async fn a_json_document_is_stored_as_text_with_integers_and_sorted_members() {
    // The text the bridge writes for `json({ n: 5000000000, a: 1.5 })`.
    let sealed = sdk_seal_json(r#"{"n":5000000000,"a":1.5}"#).await;
    // The stored text is what a Go or a Rust reader parses. The integer
    // has no fraction, and the engine wrote the members in key order.
    let stored: String = engine()
        .await
        .default_keyset()
        .decrypt(sealed)
        .await
        .unwrap();
    assert_eq!(stored, r#"{"a":1.5,"n":5000000000}"#);
}

#[tokio::test]
async fn an_altered_ciphertext_does_not_open() {
    let mut bytes = sdk_seal(vec![one("intact")]).await.remove(0).to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let altered = stack_encrypt::Ciphertext::from_bytes(&bytes).unwrap();
    let error = unseal(&engine().await, vec![altered]).await.unwrap_err();
    assert_eq!(error.code, "stack_encrypt::aead");
    assert!(!error.message.contains("intact"));
}

#[tokio::test]
async fn a_ciphertext_of_another_seed_does_not_open() {
    let other = StackCipher::builder()
        .kms(DeterministicSource::new([1; 32]))
        .init()
        .await
        .unwrap();
    let sealed = sdk_seal(vec![one("elsewhere")]).await;
    assert!(unseal(&other, sealed).await.is_err());
}

/// `keyset.decrypt` is confined to its keyset and `cipher.decrypt` is not.
/// The two differ only in the `Confined` they pass to `open_in`.
#[tokio::test]
async fn a_keyset_refuses_another_keysets_ciphertext_and_the_cipher_opens_it() {
    let cipher = engine().await;
    let other = cipher.keyset(stack_encrypt::kms::IdentifiedBy::Name(
        "another-keyset".to_owned().into(),
    ));
    let sealed = seal(&other, vec![one("in another keyset")]).await.unwrap();
    let engine = Engine::Testing(Box::new(cipher));

    let refused = open_in(&engine, sealed.clone(), Confined::ToDefault)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "stack_encrypt::foreign_keyset");

    let opened = open_in(&engine, sealed, Confined::No)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        opened.frame(),
        OwnedFrame::of("in another keyset").unwrap().frame()
    );
}

/// A deterministic key source that counts the key requests it receives.
struct Counting {
    inner: DeterministicSource,
    generates: AtomicUsize,
    retrieves: AtomicUsize,
}

impl KeySourceKind for Counting {
    type Kind = OwnIdentity;
}

impl DataKeySource for Counting {
    async fn generate_keys(
        &self,
        payloads: Vec<GenerateKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<Cow<'_, UnverifiedContext>>,
    ) -> Result<Vec<DataKeyWithTag>, Error> {
        let _ = self.generates.fetch_add(1, Ordering::SeqCst);
        self.inner
            .generate_keys(payloads, keyset_id, unverified_context)
            .await
    }

    async fn retrieve_keys(
        &self,
        payloads: Vec<RetrieveKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<&UnverifiedContext>,
    ) -> Result<Vec<DataKey>, Error> {
        let _ = self.retrieves.fetch_add(1, Ordering::SeqCst);
        self.inner
            .retrieve_keys(payloads, keyset_id, unverified_context)
            .await
    }
}

impl IndexKeySource for Counting {
    async fn load_index_key(
        &self,
        keyset_id: Option<IdentifiedBy>,
    ) -> Result<(Uuid, IndexKey), Error> {
        self.inner.load_index_key(keyset_id).await
    }
}

async fn counting() -> StackCipher<Counting> {
    StackCipher::builder()
        .kms(Counting {
            inner: DeterministicSource::new(SEED),
            generates: AtomicUsize::new(0),
            retrieves: AtomicUsize::new(0),
        })
        .init()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_array_is_one_key_request_each_way_and_opens_in_order() {
    let cipher = counting().await;
    let sealed = seal(
        &cipher.default_keyset(),
        vec![one("first"), one("second"), one("third")],
    )
    .await
    .unwrap();
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 1);
    let opened = unseal(&cipher, sealed).await.unwrap();
    assert_eq!(cipher.kms().retrieves.load(Ordering::SeqCst), 1);
    let opened: Vec<_> = opened.iter().map(OwnedFrame::frame).collect();
    let expected = ["first", "second", "third"].map(|text| OwnedFrame::of(text).unwrap());
    let expected: Vec<_> = expected.iter().map(OwnedFrame::frame).collect();
    assert_eq!(opened, expected);
}

#[tokio::test]
async fn an_empty_array_makes_no_request() {
    let cipher = counting().await;
    let sealed = seal(&cipher.default_keyset(), vec![]).await.unwrap();
    assert!(sealed.is_empty());
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn text_that_is_not_a_document_is_refused_without_the_text_or_a_request() {
    let cipher = counting().await;
    for text in ["{not json", r#"{"a":1,"a":2}"#, "18446744073709551616"] {
        let refused = seal(&cipher.default_keyset(), vec![document(text)])
            .await
            .unwrap_err();
        assert!(
            refused.code.starts_with("stack_encrypt::"),
            "the engine refuses the text: {}",
            refused.code
        );
        assert!(!refused.message.contains("not json"));
    }
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_container_is_refused_with_the_sdks_code_before_any_request() {
    let cipher = counting().await;
    let cases = [
        (one(vec!["a", "b"]), "recipher_js::not_a_scalar"),
        (
            one(std::collections::BTreeMap::from([("name", "Ada")])),
            "recipher_js::plain_object",
        ),
    ];
    for (value, code) in cases {
        // The refused value comes after a value that would encrypt, so no
        // value of the call is encrypted.
        let refused = seal(&cipher.default_keyset(), vec![one("fine"), value])
            .await
            .unwrap_err();
        assert_eq!(refused.code, code);
    }
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_null_with_no_declared_kind_is_refused_before_any_request() {
    let cipher = counting().await;
    let null = Sealable {
        value: OwnedFrame::null(),
        kind: None,
    };
    let refused = seal(&cipher.default_keyset(), vec![null])
        .await
        .unwrap_err();
    assert_eq!(refused.code, "recipher_js::null_value");
    assert!(refused
        .help
        .is_some_and(|help| help.contains("database `NULL`")));
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 0);
}

/// A null declared as `nullable(..)` of a fixed-width kind. The crate gives
/// the engine a typed null of the kind, as `keyset.encrypt` does, and the
/// engine refuses it today. Issue #2023 changes the engine to encrypt it as
/// a padded typed null, as a record field with `"null": "sealed"` stores
/// one. When that change merges, this test fails: change it to check that
/// the null encrypts and decrypts as null.
#[tokio::test]
async fn a_null_declared_nullable_of_a_fixed_width_kind_is_refused_until_2023() {
    let cipher = counting().await;
    for kind in [
        ValueKind::Int64,
        ValueKind::Bool,
        ValueKind::Timestamp,
        ValueKind::Uuid,
    ] {
        let declared = Declared {
            kind,
            nullable: true,
        };
        let null = Sealable {
            value: crate::cipher::typed_null(Some(declared)).unwrap(),
            kind: Some(declared),
        };
        let refused = seal(&cipher.default_keyset(), vec![null])
            .await
            .unwrap_err();
        assert_eq!(refused.code, "recipher_js::null_value", "{kind:?}");
        // The help does not suggest the call that was just refused.
        let help = refused.help.unwrap_or_default();
        assert!(help.contains("database `NULL`"), "{help}");
        assert!(help.contains("once the engine"), "{help}");
        assert!(!help.contains("nullable("), "{help}");
    }
    assert_eq!(cipher.kms().generates.load(Ordering::SeqCst), 0);
}

/// A null that Rust's `encrypt_tree` encrypted, read back with a kind. It
/// decrypts as null with `nullable(..)` of the kind, of any width, and is
/// refused with the plain kind, as Rust's `decrypt::<i64>` refuses it.
#[tokio::test]
async fn a_null_the_engine_sealed_opens_as_null_with_a_nullable_kind() {
    let cipher = engine().await;
    for (tree, kind) in [
        (
            cipher
                .default_keyset()
                .encrypt_tree(None::<i64>, ())
                .await
                .unwrap(),
            ValueKind::Int64,
        ),
        (
            cipher
                .default_keyset()
                .encrypt_tree(None::<String>, ())
                .await
                .unwrap(),
            ValueKind::String,
        ),
    ] {
        let stack_encrypt::CipherText::Single(leaf) = tree else {
            panic!("a null seals as one leaf");
        };
        let sealed = stack_encrypt::Ciphertext::from(leaf);
        let nullable = Declared {
            kind,
            nullable: true,
        };
        let read = Ciphertext::new(sealed.clone(), Some(nullable));
        let Opened::Value(opened) = read.opened(sdk_open(sealed.clone()).await).unwrap() else {
            panic!("a nullable {kind} opens as a value");
        };
        assert!(opened.frame().is_null(), "{kind}");
        let plain = Ciphertext::new(sealed.clone(), Some(Declared::plain(kind)));
        let refused = plain.opened(sdk_open(sealed).await).unwrap_err();
        assert_eq!(refused.code, "recipher_js::opened_null", "{kind}");
    }
}

/// A whole number declared as `uint64` is stored as a `uint64`. The typed
/// call decrypts it as a `u64`.
#[tokio::test]
async fn a_number_declared_as_uint64_is_stored_as_a_uint64() {
    let declared = Sealable {
        value: OwnedFrame::of(34.0f64).unwrap(),
        kind: Some(Declared::plain(ValueKind::UInt64)),
    };
    let sealed = sdk_seal(vec![declared]).await.remove(0);
    let typed: u64 = engine()
        .await
        .default_keyset()
        .decrypt(sealed.clone())
        .await
        .unwrap();
    assert_eq!(typed, 34);
    // With no kind, the value decrypts as it was stored: the frame of a
    // `u64`, and not of another integer width.
    assert_eq!(
        sdk_open(sealed).await.frame(),
        OwnedFrame::of(34u64).unwrap().frame()
    );
}

/// A number that does not convert exactly to the declared kind keeps the
/// engine's code and fields. Its help is about the conversion.
#[tokio::test]
async fn a_value_that_does_not_convert_has_a_help_about_the_conversion() {
    let declared = Sealable {
        value: OwnedFrame::of(34.5f64).unwrap(),
        kind: Some(Declared::plain(ValueKind::UInt64)),
    };
    let refused = seal(&engine().await.default_keyset(), vec![declared])
        .await
        .unwrap_err();
    assert_eq!(refused.code, "stack_encrypt::dynamic_value");
    assert_eq!(refused.fields["reason"], "field_type");
    let help = refused.help.unwrap_or_default();
    assert!(help.contains("declared kind"), "{help}");
    assert!(!help.contains("separately"), "{help}");
}
