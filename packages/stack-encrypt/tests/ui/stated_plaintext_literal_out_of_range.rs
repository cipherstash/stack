//! A literal with no suffix takes the stated type. So `70000` is a `u16`
//! for a ciphertext of a `u16`. No `u16` has that value.
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let port = ciphertext().of::<u16>().path(segment!("port"));
    let _ = port.encrypt(70000, &keyset).await;
}

fn main() {}
