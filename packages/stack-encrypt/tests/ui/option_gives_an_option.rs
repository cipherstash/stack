//! A ciphertext of an `Option` gives an `Option` of the outputs. The
//! `None` of text is not stored, so the caller must handle it.
//! `tests/ui/pass/option_outputs.rs` has the calls that compile.

use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let phone = || ciphertext().path(segment!("users")).path(segment!("phone"));

    // An `Option` of text does not give the outputs themselves.
    let _: Pending<'_, StackCipherText, K> = phone().encrypt(None::<String>, keyset).pending();

    // Nor does an `Option` of a number, although its null is sealed.
    let _: Pending<'_, StackCipherText, K> = phone().encrypt(Some(7u32), keyset).pending();
}

fn main() {}
