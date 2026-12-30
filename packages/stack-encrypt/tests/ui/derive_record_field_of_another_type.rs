//! A field of a stored record stores the encrypted form of the plaintext
//! field of the same name. A stored struct that does not encrypt the type
//! of that field does not compile.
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

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    age: i32,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    age: Email,
}

fn main() {}
