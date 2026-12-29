//! The refusals of the attributes of a stored record. Each one says what
//! to write.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::{DecryptSource, EncryptTarget};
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
#[stash(record = User, path = "users", error = TranscodeError)]
struct WithAnError {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, record = User, path = "users")]
struct RecordTwice {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, plaintext = User, path = "users")]
struct RecordAndPlaintext {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct FieldsWithNoNames(Token);

#[derive(EncryptTarget)]
#[stash(record = User)]
struct NoPath {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = ["tenants", "users"])]
struct PathOfTwoSegments {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EveryFieldIsAPassthrough {
    #[stash(passthrough)]
    id: u64,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct RawFieldName {
    r#type: Token,
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(record = User, path = "users")]
struct WithDecryptSource {
    email: Token,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct PassthroughOnAStoredStruct {
    sealed: SealedValue,
    #[stash(passthrough)]
    id: u64,
}

fn main() {}
