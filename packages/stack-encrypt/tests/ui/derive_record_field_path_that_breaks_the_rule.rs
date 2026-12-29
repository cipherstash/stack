//! The segment of a `path` attribute on a field keeps the rule of
//! `segment!`. The derive makes the segment with `segment!`, so `segment!`
//! refuses it, at the string.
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
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    #[stash(path = " mail")]
    email: Token,
}

fn main() {}
