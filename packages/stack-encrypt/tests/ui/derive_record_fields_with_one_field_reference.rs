//! The field reference of an encrypted field is a constant with the name
//! of the field in capitals. Two encrypted fields whose names differ only
//! in case would have the same constant. The derive refuses the second
//! field.
#![allow(non_snake_case)]
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// A text with no path field.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    email: String,
    eMail: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    email: Token,
    eMail: Token,
}

fn main() {}
