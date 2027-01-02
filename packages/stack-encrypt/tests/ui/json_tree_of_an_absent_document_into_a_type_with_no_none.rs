//! A document that can be absent opens only into an `Option`. A JSON tree
//! of `Option<serde_json::Value>` does not decrypt into a
//! `serde_json::Value`.
use serde_json::Value;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{json_tree, Declaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher, StackCipherText};

async fn open(cipher: &StackCipher<FakeDataKeySource>, stored: StackCipherText) {
    let _: Result<Value, _> = json_tree()
        .of::<Option<Value>>()
        .path(segment!("profile"))
        .decrypt(stored, cipher)
        .await;
}

fn main() {}
