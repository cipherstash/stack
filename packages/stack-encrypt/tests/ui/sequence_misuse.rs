//! What a sequence refuses.
//!
//! A sequence has no context of its own, so it takes no path, no partition
//! and no bind. It takes no index: the index goes on the ciphertext inside
//! `each(..)`. As a field of a record, the
//! declaration inside follows the rules of a field. A sequence encrypts a
//! sequence, and decrypts into a type that is built from one.
//! `tests/ui/pass/sequences.rs` has the sequences that compile.

use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, record, sequence, Declaration as _, EncryptionDeclaration,
    RecordDeclaration as _,
};
use stack_encrypt::{segment, Decrypt, Encrypt, KeysetCipher, StackCipher, StackCipherText};
use zeroize::Zeroize;

#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
}

fn declarations() {
    let tag = || ciphertext().path(segment!("tags"));

    // A sequence takes no path, before `each` or after it.
    let _ = sequence().path(segment!("users"));
    let _ = sequence().each(tag()).path(segment!("users"));

    // A sequence takes no partition.
    let _ = sequence().each(tag()).partition(TenantId(42u64));

    // A sequence takes no bind.
    let _ = sequence().each(tag()).bind(UniqueId(9u64));

    // A sequence takes no index.
    let _ = sequence().each(tag()).index(equality());

    // A sequence of ciphertexts with no path of their own is not a field.
    let _ = record()
        .path(segment!("users"))
        .field("tags", sequence().each(ciphertext()));

    // A sequence whose elements have a `given` partition is not a field.
    // The record takes the `given` one.
    let _ = record()
        .path(segment!("users"))
        .field("tags", sequence().each(tag().partition(given::<TenantId<u64>>())));
}

fn calls<K>(
    keyset: &KeysetCipher<'_, K>,
    encrypted: impl Fn() -> StackCipherText,
    cipher: &StackCipher<K>,
) where
    K: 'static,
{
    let tags = || sequence().each(ciphertext().path(segment!("tags")));

    // A sequence does not encrypt a scalar.
    let _ = tags().encrypt("admin", keyset);

    // A sequence does not encrypt a struct.
    let _ = tags().encrypt(
        User {
            email: String::from("ada@example.com"),
        },
        keyset,
    );

    // A sequence does not encrypt an `Option` of a sequence: a `None` is
    // not a sequence.
    let _ = tags().encrypt(Some(vec!["admin"]), keyset);

    // A sequence does not decrypt into text.
    let _ = tags().decrypt::<String, _>(encrypted(), cipher);

    // A sequence does not decrypt into a struct.
    let _ = tags().decrypt::<User, _>(encrypted(), cipher);

    // A sequence of ciphertexts with no context cannot encrypt.
    let _ = EncryptionDeclaration::encrypt(sequence().each(ciphertext()), vec![1u64], keyset);
}

fn main() {}
