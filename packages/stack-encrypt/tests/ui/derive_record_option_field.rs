//! The type of an encrypted field of a stored record is a stored struct.
//! An `Option` of a stored struct is not one, so the field does not
//! compile. A stored struct that lists `plaintext = Option<String>` stores
//! a plaintext field that may be null.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// A text as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = String, plaintext = Option<String>, error = TranscodeError)]
struct Text {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Profile {
    name: String,
    nickname: Option<String>,
}

#[derive(EncryptTarget)]
#[stash(record = Profile, path = "profiles")]
struct EncryptedProfile {
    name: Text,
    nickname: Option<Text>,
}

fn main() {}
