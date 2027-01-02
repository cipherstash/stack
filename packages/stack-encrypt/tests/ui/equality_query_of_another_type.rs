//! A query of the equality index takes a value of the plaintext that the
//! ciphertext states, or a borrow of one. A value of another type derives
//! a term that no row has, so it does not compile.
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher};

fn query<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let email = ciphertext()
        .of::<String>()
        .index(equality())
        .path(segment!("email"));

    // A number, where the email is text.
    let _ = email.query::<op::Eq>().encrypt(42u32, keyset);

    // An `Option`, where the email is never null.
    let _ = email.query::<op::Eq>().encrypt(Some("ada@example.com"), keyset);
}

fn main() {}
