//! A JSON tree takes a `serde_json::Value`, a `JsonPlaintext`, or a struct
//! or a map inside `AsJson`. At the top of a call, a struct or a map that
//! is not inside `AsJson` does not compile. A number is not a document.
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, KeysetCipher};

#[derive(stack_encrypt::Encrypt)]
struct Address {
    city: String,
}

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A struct needs `AsJson` at the top of a call.
    let _ = json_tree().path(segment!("profile")).encrypt(
        Address {
            city: String::from("London"),
        },
        keyset,
    );

    // A number is not a document.
    let _ = json_tree().path(segment!("profile")).encrypt(34u32, keyset);
}

fn main() {}
