//! The plaintext of a stored record is a struct with named fields. A
//! `String` is not.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

/// An email as a field of a record stores it: its labelled path, its
/// sealed value, and its equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(EncryptTarget)]
#[stash(record = String, path = "users")]
struct EncryptedUser {
    email: Email,
}

fn main() {}
