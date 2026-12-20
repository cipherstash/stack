//! `ciphertext()` takes one scalar, or an `Option` of one. A newtype over
//! an `Option` is neither, so `ciphertext()` refuses it. The `Option` goes
//! outside the newtype: `Option<Nickname>`, with `struct Nickname(String)`.
//! `tests/derived_newtypes.rs` shows that this form stores the same value.

use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, Encrypt, KeysetCipher};
use zeroize::Zeroize;

/// A nickname that can be absent, with the `Option` inside the newtype.
#[derive(Encrypt, Zeroize)]
struct Nickname(Option<String>);

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let field = || ciphertext().path(segment!("users")).path(segment!("nickname"));

    // A ciphertext does not encrypt a newtype over an `Option`.
    let _ = field().encrypt(Nickname(Some(String::from("ada"))), keyset);
}

fn main() {}
