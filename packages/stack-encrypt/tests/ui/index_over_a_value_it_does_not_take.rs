//! An index takes the values that its scheme is defined over. The equality
//! index takes one scalar, or an `Option` of one, as a ciphertext does. A
//! value of another shape does not compile.
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A term alone over a sequence.
    let _ = equality()
        .path(segment!("tags"))
        .encrypt(vec![String::from("admin")], keyset);

    // A ciphertext with an index over a sequence.
    let _ = ciphertext()
        .index(equality())
        .path(segment!("tags"))
        .encrypt(vec![String::from("admin")], keyset);
}

fn main() {}
