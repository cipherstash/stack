//! A ciphertext that states its plaintext takes only a value that is
//! stored as that plaintext, and opens only into that plaintext. An `i64`
//! is not an `i32`. Text is not an `i32` either.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher, StackCipherText};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let age = || ciphertext().of::<i32>().path(segment!("age"));
    let _ = age().encrypt(7i64, &keyset).await;
    let _ = age().encrypt("seven", &keyset).await;
}

async fn open(stored: StackCipherText, cipher: &StackCipher<FakeDataKeySource>) {
    let _: Result<i64, _> = ciphertext()
        .of::<i32>()
        .path(segment!("age"))
        .decrypt(stored, cipher)
        .await;
}

fn main() {}
