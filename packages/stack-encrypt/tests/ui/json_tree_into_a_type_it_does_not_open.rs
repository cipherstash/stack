//! A JSON tree decrypts into a `serde_json::Value`, a `JsonPlaintext`, or
//! the JSON text, a `String`. A number does not compile.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{json_tree, Declaration as _};
use stack_encrypt::{segment, StackCipher, StackCipherText};

fn open<K: 'static>(cipher: &StackCipher<K>, stored: StackCipherText) {
    let _ = json_tree()
        .path(segment!("profile"))
        .decrypt::<u64, _>(stored, cipher);
}

fn main() {}
