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
//! The tests also pin the plaintext inside each leaf. A sealed leaf has a
//! random AES-GCM nonce, so its encrypted bytes cannot be compared. So the
//! tests seal under the deterministic key source, and keep the data keys it
//! generates. They open each leaf with those keys and with aws-lc-rs
//! directly, not with Stack Encrypt. Then they pin the plaintext that was
//! sealed. A document seals as the text leaf of its compact JSON on every
//! path. An absent document seals as the plain null.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use eql_bindings::encryption::{EqlTargets, NativeCiphertextVisitor as NativeLeaf};
use eql_bindings::v3::terms::Ciphertext;
use eql_bindings::v4::json;
use eql_bindings::v4::plaintext::JsonPlaintext;
use eql_bindings::Identifier;
use recipher_aead::seal::Cipher;
use recipher_aead::{Context, FrameWriter, IntoContext, Unspecified};
use serde_json::{json, Value};
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record};
use stack_encrypt::sealed::{Reader, Visitor};
use stack_encrypt::{
    AsProtectedRef as _, CipherText, Encrypt, EncryptInto, EncryptNull, NonEmpty, SealedValue,
    StackCipher, StackCipherText,
};
use stack_kms::{
    DataKey, DataKeySource, DataKeyWithTag, DeterministicSource, GenerateKeyPayload, IdentifiedBy,
    IndexKey, IndexKeySource, RetrieveKeyPayload, UnverifiedContext,
};
use uuid::Uuid;
use vitaminc_protected::{Buffer, Controlled as _, Protected};

const SEED: [u8; 32] = *b"eql opaque json bytes v1        ";

/// The document every test seals, and its compact JSON text.
fn document() -> Value {
    json!({"a": [1, "x"], "b": null})
}
const TEXT: &str = r#"{"a":[1,"x"],"b":null}"#;

/// The leaf the document seals as on every path: the text tag `0x0a`, then
/// the compact JSON, with no length. It is the leaf stack-encrypt's
/// `tests/fixtures/value_bytes_v1.json` pins for a `JsonPlaintext` on the
/// typed Rust path (`json.typed_leaf.leaf`).
const DOCUMENT_LEAF: &str = "0a7b2261223a5b312c2278225d2c2262223a6e756c6c7d";

/// The leaf an absent document seals as: the plain null. A document has no
/// fixed length, so its null is not padded.
const NULL_LEAF: &str = "00";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// =============================================================================
// Opening a sealed leaf to the plaintext sealed in it
// =============================================================================

type Keys = Arc<Mutex<HashMap<Vec<u8>, [u8; 32]>>>;

/// [`DeterministicSource`], keeping each data key it generates by its IV.
struct KeptKeys {
    inner: DeterministicSource,
    keys: Keys,
}

impl stack_kms::KeySourceKind for KeptKeys {
    type Kind = stack_kms::OwnIdentity;
}

impl DataKeySource for KeptKeys {
    async fn generate_keys(
        &self,
        payloads: Vec<GenerateKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<Cow<'_, UnverifiedContext>>,
    ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
        let keys = self
            .inner
            .generate_keys(payloads, keyset_id, unverified_context)
            .await?;
        let mut kept = self.keys.lock().unwrap();
        for key in &keys {
            let _ = kept.insert(key.key.iv.to_vec(), *key.key.key());
        }
        Ok(keys)
    }

    async fn retrieve_keys(
        &self,
        payloads: Vec<RetrieveKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<&UnverifiedContext>,
    ) -> Result<Vec<DataKey>, stack_kms::Error> {
        self.inner
            .retrieve_keys(payloads, keyset_id, unverified_context)
            .await
    }
}

impl IndexKeySource for KeptKeys {
    async fn load_index_key(
        &self,
        keyset_id: Option<IdentifiedBy>,
    ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
        self.inner.load_index_key(keyset_id).await
    }
}

/// A cipher over [`KeptKeys`], and the keys it keeps.
async fn cipher() -> (StackCipher<KeptKeys>, Keys) {
    let keys = Keys::default();
    let cipher = StackCipher::builder()
        .kms(KeptKeys {
            inner: DeterministicSource::new(SEED),
            keys: Arc::clone(&keys),
        })
        .init()
        .await
        .expect("build cipher");
    (cipher, keys)
}

/// The version byte at the front of every sealed leaf.
const LEAF_VERSION: u8 = 2;

/// Opens a stored leaf with its kept key, and keeps each plaintext it
/// opened. The AAD is the one Stack Encrypt binds a leaf to: a PAE of
/// `stack-encrypt/leaf`, the format version, the keyset, the AAD of the
/// leaf's place and the key tag.
struct Reveal<'k> {
    keys: &'k HashMap<Vec<u8>, [u8; 32]>,
    opened: RefCell<Vec<String>>,
}

impl Cipher for Reveal<'_> {
    type Leaf = SealedValue;
    type Error = Unspecified;

    fn seal(&self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<SealedValue, Unspecified> {
        Err(Unspecified)
    }

    fn open(
        &self,
        leaf: SealedValue,
        aad: &Context<'_>,
    ) -> Result<Protected<Vec<u8>>, Unspecified> {
        let (keyset_id, iv, tag, ciphertext) = leaf.into_parts();
        let key = self.keys.get(iv.as_slice()).ok_or(Unspecified)?;
        let aad = Context::pae(&[
            b"stack-encrypt/leaf",
            &[SealedValue::FORMAT_VERSION],
            keyset_id.as_bytes(),
            aad.as_bytes(),
            &tag,
        ]);
        let plaintext = open_leaf_bytes(key, ciphertext, &aad)?;
        self.opened.borrow_mut().push(hex(plaintext.risky_ref()));
        Ok(plaintext)
    }
}

/// Open the bytes of one sealed leaf with aws-lc-rs directly.
///
/// A leaf is `version(1) ‖ nonce(12) ‖ ciphertext ‖ tag(16)`. The cipher
/// authenticates the leaf's AAD with the version bound into it, by
/// `Context::for_leaf`.
fn open_leaf_bytes(
    key: &[u8; 32],
    leaf: Vec<u8>,
    aad: &Context<'_>,
) -> Result<Protected<Vec<u8>>, Unspecified> {
    let (&version, rest) = leaf.split_first().ok_or(Unspecified)?;
    if version != LEAF_VERSION || rest.len() < 12 {
        return Err(Unspecified);
    }
    let (nonce, sealed) = rest.split_at(12);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Unspecified)?;
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| Unspecified)?;
    let aad = aad.for_leaf(LEAF_VERSION);
    let mut in_out = sealed.to_vec();
    let opened = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut in_out)
        .map_err(|_| Unspecified)?
        .len();
    in_out.truncate(opened);
    Ok(Protected::new(in_out))
}

/// The plaintext of the one leaf of a stored `c`, sealed under the column.
fn reveal(keys: &Keys, c: Ciphertext, column: NonEmpty<Identifier>) -> String {
    let tree: StackCipherText = c.read(NativeLeaf).expect("a stack-encrypt leaf");
    let keys = keys.lock().unwrap();
    let reveal = Reveal {
        keys: &keys,
        opened: RefCell::default(),
    };
    let mut out = Buffer::default();
    recipher_aead::decrypt_into(
        &reveal,
        tree,
        column.into_context(),
        FrameWriter::new(&mut out),
    )
    .unwrap_or_else(|_| panic!("the leaf opens under its kept key"));
    let mut opened = reveal.opened.into_inner();
    assert_eq!(opened.len(), 1, "one leaf");
    opened.remove(0)
}

/// The value of a stored `c`, decrypted through Stack Encrypt under the
/// column. A document decrypts to its text. An absent document decrypts to
/// `None`.
async fn decrypted(
    cipher: &StackCipher<KeptKeys>,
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
        fn visit<S: recipher_aead::plaintext::AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            recipher_aead::plaintext::visit_map(sink, Some(1), [("profile", &self.0)])
        }
    }

    impl EncryptNull for Row {}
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

/// What the data plan stores for one `profile` value: its `c`, `None` for
/// SQL `NULL`, or the refusal's reason.
async fn through_the_data_plan(
    cipher: &StackCipher<KeptKeys>,
    null: Option<&str>,
    value: OwnedFrame,
) -> Result<Option<Ciphertext>, String> {
    let keyset = cipher.default_keyset();
    let pending =
        record::encrypt_with(&keyset, row(value), &plan(null), &EqlTargets).map_err(|error| {
            match error.reason() {
                Some(reason) => reason.as_str().to_owned(),
                None => error.to_string(),
            }
        })?;
    let sealed = pending.await.expect("the record seals");
    Ok(stored(&sealed).map(|stored| stored.c))
}

// =============================================================================
// The tests
// =============================================================================

/// The document's text, in a text frame or a bytes frame, seals through the
/// data plan as the text leaf of its compact JSON. It decrypts to that
/// text.
#[tokio::test]
async fn the_data_plan_seals_a_document_as_its_compact_text() {
    let (cipher, keys) = cipher().await;
    // Spacing is the caller's: the document is sealed as its compact text.
    let spaced = r#" { "a" : [ 1, "x" ], "b" : null } "#;
    for value in [
        frame(String::from(TEXT)),
        frame(TEXT.as_bytes().to_vec()),
        frame(String::from(spaced)),
    ] {
        let c = through_the_data_plan(&cipher, None, value)
            .await
            .expect("the record seals")
            .expect("a document is stored");
        assert_eq!(reveal(&keys, c.clone(), column()), DOCUMENT_LEAF);
        assert_eq!(decrypted(&cipher, c, column()).await.as_deref(), Some(TEXT));
    }
}

/// The typed `Json` target seals a `JsonPlaintext` as the same leaf, and so
/// does stack-encrypt's `encrypt_tree` of it alone.
#[tokio::test]
async fn the_typed_target_seals_the_same_text() {
    let (cipher, keys) = cipher().await;
    let keyset = cipher.default_keyset();
    let typed: json::Json = JsonPlaintext::from(document())
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(reveal(&keys, typed.c.clone(), column()), DOCUMENT_LEAF);
    assert_eq!(
        decrypted(&cipher, typed.c, column()).await.as_deref(),
        Some(TEXT)
    );

    let some: json::Json = Some(JsonPlaintext::from(document()))
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(reveal(&keys, some.c.clone(), column()), DOCUMENT_LEAF);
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
    assert_eq!(reveal(&keys, c.clone(), column()), DOCUMENT_LEAF);
    assert_eq!(decrypted(&cipher, c, column()).await.as_deref(), Some(TEXT));
}

/// An absent document. The typed target's `None` seals the plain null, and
/// the null decrypts to no value. Through the data plan, a null under `"sql"` stores
/// nothing. A null with no `null` policy is refused before any key. So the
/// data plan never seals an absent document.
#[tokio::test]
async fn an_absent_document_decrypts_to_no_value() {
    let (cipher, keys) = cipher().await;
    let keyset = cipher.default_keyset();
    let none: json::Json = None::<JsonPlaintext>
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_eq!(reveal(&keys, none.c.clone(), column()), NULL_LEAF);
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
