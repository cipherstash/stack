//! A stored struct stores one value, of a scalar type or an `Option` of
//! one. A struct as its plaintext does not compile. The message says that
//! `User` is not the Rust type of a kind. A struct is the plaintext of a
//! stored record: `record = User`.
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    id: u64,
    email: String,
    age: i32,
}

#[derive(EncryptTarget)]
#[stash(plaintext = User, error = TranscodeError, path = "users")]
struct EncryptedUser {
    sealed: SealedValue,
}

fn main() {}
