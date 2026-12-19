//! What a declaration gives for each type of value.
//! `tests/ui/option_gives_an_option.rs` has the calls that the compiler
//! refuses.

use stack_encrypt::encrypt::{
    ciphertext, equality, record, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{segment, Encrypt, KeysetCipher, Pending, StackCipherText};

#[derive(Encrypt)]
struct User {
    phone: Option<String>,
}

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let phone = || ciphertext().path(segment!("users")).path(segment!("phone"));

    // A value that is always present gives the outputs.
    let _: Pending<'_, StackCipherText, K> = phone().encrypt("+61 400 000 000", keyset).pending();

    // An `Option` gives an `Option` of the outputs.
    let _: Pending<'_, Option<StackCipherText>, K> =
        phone().encrypt(None::<String>, keyset).pending();
    let _: Pending<'_, Option<StackCipherText>, K> = phone().encrypt(None::<u32>, keyset).pending();

    // So does a ciphertext with an index, and a term alone.
    let _: Pending<'_, Option<StackCipherText>, K> = ciphertext()
        .index(equality())
        .path(segment!("phone"))
        .encrypt(None::<String>, keyset)
        .pending();
    let _: Pending<'_, Option<StackCipherText>, K> = equality()
        .path(segment!("phone"))
        .encrypt(None::<String>, keyset)
        .pending();

    // A record is always stored. A field whose value is not stored has no
    // entry.
    let _: Pending<'_, StackCipherText, K> = record()
        .path(segment!("users"))
        .field("phone", ciphertext().path(segment!("phone")))
        .encrypt(User { phone: None }, keyset)
        .pending();
}

fn main() {}
