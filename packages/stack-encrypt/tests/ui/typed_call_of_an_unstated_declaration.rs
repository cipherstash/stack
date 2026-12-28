//! A declaration that states no plaintext has no typed output. Neither
//! `typed` nor `decrypt_typed` compiles for it, with an index or without.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::Encrypted;
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let _ = ciphertext()
        .path(segment!("users"))
        .encrypt(7u64, &keyset)
        .typed()
        .await;
    let _ = ciphertext()
        .index(equality())
        .path(segment!("users"))
        .encrypt(7u64, &keyset)
        .typed()
        .await;
}

async fn open(stored: Encrypted<u64>, cipher: &StackCipher<FakeDataKeySource>) {
    let _: Result<u64, _> = ciphertext()
        .path(segment!("users"))
        .decrypt_typed(stored, cipher)
        .await;
}

fn main() {}
