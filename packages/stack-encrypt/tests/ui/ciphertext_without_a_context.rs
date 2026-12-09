//! A ciphertext with no context cannot encrypt or decrypt.

use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _};
use stack_encrypt::{KeysetCipher, StackCipher, StackCipherText};

fn seal<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let _ = ciphertext().encrypt("ada@example.com", keyset);
}

fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    let _ = ciphertext().decrypt::<String, _>(encrypted, cipher);
}

fn main() {}
