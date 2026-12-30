//! The record stores its path once, as a label or not. So each encrypted
//! field stores the path, or none does. A field that stores the path beside
//! a field that does not, does not compile.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// An email as a field of a record stores it: its labelled path, its
/// sealed value, and its equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

/// A text with no path field.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Contact {
    email: String,
    phone: String,
}

#[derive(EncryptTarget)]
#[stash(record = Contact, path = "contacts")]
struct EncryptedContact {
    email: Email,
    phone: Token,
}

fn main() {}
