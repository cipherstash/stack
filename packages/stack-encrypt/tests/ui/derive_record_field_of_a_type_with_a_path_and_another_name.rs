//! A field with no `path` attribute takes its name as its segment. When
//! its type states a path of another text, the program would read two
//! segments for the field. So the field does not compile: it states its
//! segment with `#[stash(path = "..")]`.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// A note with the path `notes` of its own.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError, path = "notes")]
struct Notes {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    user_note: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    user_note: Notes,
}

fn main() {}
