//! A struct with named fields that derives `Encrypt` is a record, and not
//! one value. `keyset.encrypt` encrypts one value into one `SealedValue`,
//! so it refuses the struct. A record declaration encrypts it.
use stack_encrypt::{Encrypt, KeysetCipher};
use zeroize::Zeroize;

/// A user, sealed as a record.
#[derive(Encrypt, Zeroize)]
struct User {
    email: String,
}

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let _ = keyset.encrypt(User {
        email: String::from("ada@example.com"),
    });
}

fn main() {}
