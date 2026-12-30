//! A passthrough that states its plaintext takes only a value that is
//! stored as that plaintext, and opens only into that plaintext. An `i64`
//! is not an `i32`. Text is not an `i32` either.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{passthrough, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{StackCipher, StackCipherText};

async fn keep(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let age = || passthrough().of::<i32>();
    let _ = age().encrypt(7i64, &keyset).await;
    let _ = age().encrypt("seven", &keyset).await;
}

async fn open(stored: StackCipherText, cipher: &StackCipher<FakeDataKeySource>) {
    let _: Result<i64, _> = passthrough().of::<i32>().decrypt(stored, cipher).await;
}

fn main() {}
