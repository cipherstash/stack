//! A record has a typed output only when every field states its
//! plaintext. The field `name` states none, so `typed` does not compile.
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, Encrypt, StackCipher};

#[derive(Encrypt)]
struct User {
    email: String,
    name: String,
}

async fn seal(cipher: &StackCipher<FakeDataKeySource>, user: User) {
    let _ = record()
        .path(segment!("users"))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .field("name", ciphertext().path(segment!("name")))
        .encrypt(user, &cipher.default_keyset())
        .typed()
        .await;
}

fn main() {}
