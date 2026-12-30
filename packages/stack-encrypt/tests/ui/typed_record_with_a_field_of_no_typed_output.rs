//! A passthrough field with no `of` and a JSON tree field have no typed
//! output. So a record with one of them has no typed output either.
//! `typed` on that record does not compile.
use stack_encrypt::encrypt::{
    ciphertext, json_tree, record, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::index::json::JsonPlaintext;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, Encrypt, StackCipher};

#[derive(Encrypt)]
struct Account {
    id: u64,
    email: String,
}

#[derive(Encrypt)]
struct Profile {
    email: String,
    profile: JsonPlaintext,
}

async fn seal_a_passthrough(cipher: &StackCipher<FakeDataKeySource>, account: Account) {
    let _ = record()
        .path(segment!("accounts"))
        .passthrough("id")
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .encrypt(account, &cipher.default_keyset())
        .typed()
        .await;
}

async fn seal_a_json_tree(cipher: &StackCipher<FakeDataKeySource>, profile: Profile) {
    let _ = record()
        .path(segment!("users"))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .field("profile", json_tree().path(segment!("profile")))
        .encrypt(profile, &cipher.default_keyset())
        .typed()
        .await;
}

fn main() {}
