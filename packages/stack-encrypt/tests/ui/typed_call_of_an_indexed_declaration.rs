//! A declaration with an index has no typed output.
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, StackCipher};

fn seal<K: Send + Sync + 'static>(cipher: &StackCipher<K>) {
    let keyset = cipher.default_keyset();
    let _ = ciphertext()
        .of::<u64>()
        .index(equality())
        .path(segment!("users"))
        .encrypt(7u64, &keyset)
        .typed()
        .pending();
}

fn main() {}
