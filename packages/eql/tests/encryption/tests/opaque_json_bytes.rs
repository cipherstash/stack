//! Opaque JSON: a document sealed as one value, EQL's `json` type
//! (`public.eql_v4_json`, the `Json` target). The JSON tree (`JsonSearch`)
//! is another scheme. These tests do not cover it.
//!
//! A language binding seals opaque JSON through a data plan: a field of type
//! `json` naming the `Json` target, whose value crosses as the document's
//! text in a text or bytes frame. A Rust program seals it through the typed
//! `Json` target from a `JsonPlaintext`. These tests decrypt each stored `c`
//! through Stack Encrypt under the column. Every path gives the document's
//! compact JSON text, and an absent document gives no value.
//!
//! The bytes inside a leaf are pinned in Stack Encrypt's own tests:
//! `JsonPlaintext` and `Option<JsonPlaintext>::None` in
//! `packages/stack-encrypt/tests/fixtures/value_bytes_v1.json`.

use eql_bindings::encryption::{EqlTargets, NativeCiphertextVisitor as NativeLeaf};
use eql_bindings::v3::terms::Ciphertext;
use eql_bindings::v4::json;
use eql_bindings::v4::plaintext::JsonPlaintext;
use eql_bindings::Identifier;
use serde_json::{json, Value};
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::sealed::transcode::{Reader, Visitor};
use stack_encrypt::{
    AsProtectedRef as _, CipherText, Encrypt, EncryptInto, NonEmpty, StackCipher, StackCipherText,
};

/// The document every test seals, and its compact JSON text.
fn document() -> Value {
    json!({"a": [1, "x"], "b": null})
}
const TEXT: &str = r#"{"a":[1,"x"],"b":null}"#;

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

/// The value of a stored `c`, decrypted through Stack Encrypt under the
/// column. A document decrypts to its text. An absent document decrypts to
/// `None`.
async fn decrypted(
    cipher: &StackCipher<FakeDataKeySource>,
    c: Ciphertext,
    column: NonEmpty<Identifier>,
) -> Option<String> {
    let tree: StackCipherText = c.read(NativeLeaf).expect("a stack-encrypt leaf");
    cipher
        .decrypt(tree, column)
        .await
        .expect("the value opens under its column")
}

// =============================================================================
// The paths
// =============================================================================

fn column() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "profile").unwrap()
}

/// A data plan of one `json` field, `profile`, naming the opaque `Json`
/// target, as a binding writes it, with the field's `null` policy.
fn plan(null: Option<&str>) -> record::Plan {
    let mut field = json!({
        "context": ["users", "profile"],
        "type": "json",
        "target": {"name": "Json"},
    });
    if let Some(policy) = null {
        field["null"] = json!(policy);
    }
    record::Plan::from_frame_with(
        dynamic::frame::serde::to_vec(&json!({ "profile": field }))
            .unwrap()
            .as_protected_ref(),
        &EqlTargets,
    )
    .expect("a valid plan")
}

fn frame<T: Encrypt>(value: T) -> OwnedFrame {
    OwnedFrame::of(value).unwrap()
}

fn row(value: OwnedFrame) -> OwnedFrame {
    struct Row(OwnedFrame);
    impl Encrypt for Row {
        fn visit<S: recipher_aead::plaintext::Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            recipher_aead::plaintext::visit_map(sink, Some(1), [("profile", &self.0)])
        }
    }
    frame(Row(value))
}

/// The stored `public.eql_v4_json` value of `profile`, or `None` when the
/// field is stored as SQL `NULL`.
fn stored(row: &StackCipherText) -> Option<json::Json> {
    let CipherText::Map(fields) = row else {
        panic!("a row is a map")
    };
    let (_, CipherText::Map(outputs)) = fields.iter().find(|(name, _)| name == "profile")? else {
        panic!("profile is a map of outputs");
    };
    let Some((_, CipherText::Passthrough(payload))) = outputs.iter().find(|(key, _)| key == "eql")
    else {
        panic!("profile's EQL value is a passthrough");
    };
    let bytes = dynamic::frame::serde::from_slice::<Bytes>(&payload.0)
        .expect("the EQL value is bytes")
        .0;
    Some(serde_json::from_slice(&bytes).expect("the EQL value is a json value"))
}

/// A byte string read out of a frame.
struct Bytes(Vec<u8>);

impl<'de> serde::Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl serde::de::Visitor<'_> for Read {
            type Value = Bytes;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(v))
            }
        }
        d.deserialize_bytes(Read)
    }
}

/// What the data plan stores for one `profile` value: the value of its
/// `c`, `None` for SQL `NULL`, or the refusal's reason.
async fn through_the_data_plan(
    cipher: &StackCipher<FakeDataKeySource>,
    null: Option<&str>,
    value: OwnedFrame,
) -> Result<Option<Option<String>>, String> {
    let keyset = cipher.default_keyset();
    let pending =
        record::encrypt_with(&keyset, row(value), &plan(null), &EqlTargets).map_err(|error| {
            match error.reason() {
                Some(reason) => reason.as_str().to_owned(),
                None => error.to_string(),
            }
        })?;
    let sealed = pending.await.expect("the record seals");
    match stored(&sealed) {
        Some(stored) => Ok(Some(decrypted(cipher, stored.c, column()).await)),
        None => Ok(None),
    }
}

// =============================================================================
// The tests
// =============================================================================

/// The document's text, in a text frame or a bytes frame, seals through the
/// data plan, and decrypts to the document's compact text.
#[tokio::test]
async fn the_data_plan_seals_a_document_as_its_compact_text() {
    let cipher = cipher().await;
    // Spacing is the caller's: the document is sealed as its compact text.
    let spaced = r#" { "a" : [ 1, "x" ], "b" : null } "#;
    for value in [
        frame(String::from(TEXT)),
        frame(TEXT.as_bytes().to_vec()),
        frame(String::from(spaced)),
    ] {
        assert_eq!(
            through_the_data_plan(&cipher, None, value).await,
            Ok(Some(Some(TEXT.into())))
        );
    }
}

/// The typed `Json` target seals a `JsonPlaintext` as the same text, and so
/// does stack-encrypt's `encrypt_tree` of it alone.
#[tokio::test]
async fn the_typed_target_seals_the_same_text() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed: json::Json = JsonPlaintext::from(document())
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(
        decrypted(&cipher, typed.c, column()).await.as_deref(),
        Some(TEXT)
    );

    let some: json::Json = Some(JsonPlaintext::from(document()))
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(
        decrypted(&cipher, some.c, column()).await.as_deref(),
        Some(TEXT)
    );

    let tree = keyset
        .encrypt_tree(JsonPlaintext::from(document()), column())
        .await
        .unwrap();
    let CipherText::Single(leaf) = tree else {
        panic!("a document seals as one leaf")
    };
    let c = eql_bindings::encryption::CiphertextVisitor
        .sealed(leaf)
        .expect("an EQL ciphertext");
    assert_eq!(decrypted(&cipher, c, column()).await.as_deref(), Some(TEXT));
}

/// An absent document. The typed target's `None` seals a null, and the null
/// decrypts to no value. Through the data plan, a null under `"sql"` stores
/// nothing. A null with no `null` policy is refused before any key. So the
/// data plan never seals an absent document.
#[tokio::test]
async fn an_absent_document_decrypts_to_no_value() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let none: json::Json = None::<JsonPlaintext>
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(decrypted(&cipher, none.c, column()).await, None);

    let null = || {
        frame(recipher_aead::plaintext::Raw(
            None,
            recipher_aead::plaintext::Physical::Null,
        ))
    };
    assert_eq!(
        through_the_data_plan(&cipher, Some("sql"), null()).await,
        Ok(None)
    );
    let unset = through_the_data_plan(&cipher, None, null()).await;
    assert_eq!(unset, Err("field_type".into()));
}
