//! A literal with no suffix takes the stated type. So `-1` is a `u16`
//! for a ciphertext of a `u16`. A `u16` has no negative value. A
//! literal with a suffix keeps its own type, and a `Some` is still an
//! `Option`.
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let port = || ciphertext().of::<u16>().path(segment!("port"));
    let balance = || ciphertext().of::<i64>().path(segment!("balance"));
    let _ = port().encrypt(-1, &keyset).await;
    let _ = balance().encrypt(7i32, &keyset).await;
    let _ = balance().encrypt(Some(7), &keyset).await;
}

fn main() {}
