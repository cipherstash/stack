//! `#[derive(Encrypt)]` on a newtype writes `Encrypt` and no trait of a
//! shape. So `ciphertext()` does not encrypt a derived newtype, though
//! `ciphertext()` decrypts into one: `tests/ui/pass/scalar_decrypt_targets.rs`
//! has that call. How a newtype says that it is a scalar is not decided.

use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, Encrypt, KeysetCipher};

/// An email address, sealed as the text inside it.
#[derive(Encrypt)]
struct Email(String);

fn seal<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let email = ciphertext().path(segment!("users")).path(segment!("email"));
    let _ = email.encrypt(Email(String::from("ada@example.com")), keyset);
}

fn main() {}
