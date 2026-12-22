//! Each use of a JSON tree here must compile. The document is given as a
//! `serde_json::Value`, parsed, and as a struct and a map inside `AsJson`.
//! It can be absent at the top of a call. It is on a field of a record and
//! on the elements of a sequence, where it can be null. It decrypts into a
//! `serde_json::Value`, a `JsonPlaintext`, and its JSON text.
use std::collections::BTreeMap;

use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptionDeclaration as _, Decrypts};
use stack_encrypt::encrypt::{
    ciphertext, json_tree, record, sequence, Declaration as _, EncryptionDeclaration, Encrypts,
    RecordDeclaration as _,
};
use stack_encrypt::index::json::{JsonPath, JsonPlaintext};
use stack_encrypt::{segment, AsJson, KeysetCipher, StackCipher, StackCipherText};

/// A field with a JSON tree. Its context has a partition and a bind. The
/// return type names what it takes and what it opens into.
fn profile() -> impl EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
       + Encrypts<serde_json::Value>
       + Encrypts<Option<serde_json::Value>>
       + Encrypts<JsonPlaintext>
       + Encrypts<AsJson<Address>>
       + Encrypts<AsJson<BTreeMap<String, String>>>
       + Decrypts<serde_json::Value>
       + Decrypts<Option<serde_json::Value>>
       + Decrypts<JsonPlaintext>
       + Decrypts<String>
       + Clone {
    json_tree()
        .ordered([JsonPath::parse("$.age").expect("a path")])
        .unsealed_root()
        .path(segment!("users"))
        .path(segment!("profile"))
        .partition(given::<TenantId<u64>>())
        .bind(UniqueId(42u64))
}

#[derive(stack_encrypt::Encrypt)]
struct Address {
    city: String,
    zip: Option<String>,
}

/// A struct with an `AsJson` member walks as the value inside.
#[derive(stack_encrypt::Encrypt)]
struct Customer {
    address: AsJson<Address>,
}

#[derive(stack_encrypt::Encrypt, stack_encrypt::Decrypt, zeroize::Zeroize)]
struct User {
    email: String,
    profile: Option<JsonPlaintext>,
}

fn calls<K: 'static>(
    keyset: &KeysetCipher<'_, K>,
    cipher: &StackCipher<K>,
    [record_row, sequence_rows, document]: [StackCipherText; 3],
) {
    let _ = profile().encrypt(serde_json::json!({"a": 1}), keyset);
    let _ = profile().encrypt(None::<serde_json::Value>, keyset);
    let _ = profile().encrypt(JsonPlaintext::from(serde_json::json!({"a": 1})), keyset);
    let _ = profile().encrypt(
        AsJson(Address {
            city: String::from("London"),
            zip: None,
        }),
        keyset,
    );
    let _ = profile().encrypt(
        AsJson(BTreeMap::from([(String::from("a"), String::from("b"))])),
        keyset,
    );
    let _ = json_tree().path(segment!("customers")).encrypt(
        AsJson(Customer {
            address: AsJson(Address {
                city: String::from("London"),
                zip: None,
            }),
        }),
        keyset,
    );

    // A record with a nullable document.
    let users = record()
        .path(segment!("users"))
        .field("email", ciphertext().path(segment!("email")))
        .field("profile", json_tree().path(segment!("profile")));
    let _ = users.clone().encrypt(
        User {
            email: String::from("ada@example.com"),
            profile: None,
        },
        keyset,
    );
    let _ = users.decrypt::<User, _>(record_row, cipher);

    // A sequence of nullable documents.
    let profiles = sequence().each(json_tree().path(segment!("profiles")));
    let _ = profiles.clone().encrypt(vec![Some(JsonPlaintext::from(serde_json::json!(null))), None], keyset);
    let _ = profiles.decrypt::<Vec<Option<String>>, _>(sequence_rows, cipher);

    // The document, as a `serde_json::Value`.
    let _ = json_tree()
        .path(segment!("profile"))
        .decrypt::<serde_json::Value, _>(document, cipher);
}

fn main() {}
