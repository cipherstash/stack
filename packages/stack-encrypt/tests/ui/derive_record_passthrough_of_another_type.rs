//! A passthrough field of a stored record has the type of the plaintext
//! field of the same name. Another type does not compile.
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
    id: u64,
    email: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    #[stash(passthrough)]
    id: String,
    email: Email,
}

fn main() {}
