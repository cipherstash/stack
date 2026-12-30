//! The segment of `path` keeps the rule of `segment!`. The derive makes the
//! segment with `segment!`, so `segment!` refuses each of these, at the
//! string.
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "email ")]
struct SegmentWithWhitespace {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "")]
struct EmptySegment {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users\0")]
struct SegmentWithAControlCharacter {
    sealed: SealedValue,
}

fn main() {}
