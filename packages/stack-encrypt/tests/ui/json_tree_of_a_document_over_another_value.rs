//! At the top of a call, a JSON tree of the document `T` takes a `T`. A
//! JSON tree of `Option<T>` takes a `T` or an `Option<T>`. A declaration of
//! a `serde_json::Value` takes no `JsonPlaintext`, and no `Option`.
use serde_json::Value;
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::json::JsonPlaintext;
use stack_encrypt::{segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>, document: JsonPlaintext) {
    // A declaration of a `serde_json::Value` takes no `JsonPlaintext`.
    let _ = json_tree()
        .of::<Value>()
        .path(segment!("profile"))
        .encrypt(document, keyset);

    // A document that is never absent takes no `Option`.
    let _ = json_tree()
        .of::<Value>()
        .path(segment!("profile"))
        .encrypt(None::<Value>, keyset);
}

fn main() {}
