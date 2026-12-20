//! A newtype that derives `Encrypt` has the shape of its inner type, and no
//! other. A declaration refuses a newtype whose inner type has another
//! shape. `tests/ui/pass/derived_newtypes.rs` has the calls that compile.

use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{segment, Encrypt, KeysetCipher};
use zeroize::Zeroize;

/// An email address: a newtype over a scalar.
#[derive(Encrypt, Zeroize)]
struct Email(String);

/// The tags of a user: a newtype over a sequence.
#[derive(Encrypt, Zeroize)]
struct Tags(Vec<String>);

fn email() -> Email {
    Email(String::from("ada@example.com"))
}

fn tags() -> Tags {
    Tags(vec![String::from("admin")])
}

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let address = || ciphertext().path(segment!("users")).path(segment!("email"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
    };

    // A ciphertext does not encrypt a newtype over a sequence.
    let _ = address().encrypt(tags(), keyset);

    // A sequence does not encrypt a newtype over a scalar.
    let _ = sequence().each(address()).encrypt(email(), keyset);

    // A record does not encrypt a newtype over a scalar.
    let _ = users().encrypt(email(), keyset);

    // The older call encrypts one scalar, and not a newtype over a
    // sequence.
    let _ = keyset.encrypt(tags());
}

fn main() {}
