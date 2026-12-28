//! A ciphertext of a plaintext that is not an `Option` takes no `Option`,
//! so it never seals a null. A ciphertext of an `Option` opens only into
//! an `Option`, because its value can be null.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher, StackCipherText};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let age = || ciphertext().of::<u32>().path(segment!("age"));
    let _ = age().encrypt(Some(7u32), &keyset).await;
    let _ = age().encrypt(None::<u32>, &keyset).await;
}

async fn open(stored: StackCipherText, cipher: &StackCipher<FakeDataKeySource>) {
    let _: Result<u32, _> = ciphertext()
        .of::<Option<u32>>()
        .path(segment!("age"))
        .decrypt(stored, cipher)
        .await;
}

fn main() {}
