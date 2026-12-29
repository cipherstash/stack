//! The refusals of the `path` attribute on a field of a stored record.
//! Each one says what to write.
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
    id: u64,
    email: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct PathOnAPassthroughField {
    #[stash(passthrough, path = "id")]
    id: u64,
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct PathOfTwoSegments {
    #[stash(path = ["profile", "email"])]
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct PathThatIsNotAString {
    #[stash(path = email)]
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct PathGivenTwice {
    #[stash(path = "email", path = "mail")]
    email: Token,
}

fn main() {}
