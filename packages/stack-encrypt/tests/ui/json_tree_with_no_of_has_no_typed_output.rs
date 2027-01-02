//! A `json_tree()` with no `of` states no document, so it has no typed
//! output. `typed()` on it does not compile, in a field of a record too.
//! The message names `of`.
use serde_json::Value;
use stack_encrypt::encrypt::{
    json_tree, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::index::json::JsonPlaintext;
use stack_encrypt::{segment, KeysetCipher};

#[derive(stack_encrypt::Encrypt)]
struct User {
    profile: JsonPlaintext,
}

async fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>, document: Value, user: User) {
    let _ = json_tree()
        .path(segment!("profile"))
        .encrypt(document, keyset)
        .typed()
        .await;

    let _ = record()
        .path(segment!("users"))
        .field("profile", json_tree().path(segment!("profile")))
        .encrypt(user, keyset)
        .typed()
        .await;
}

fn main() {}
