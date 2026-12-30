//! A stored struct with a path names its error. A struct with `path` and no
//! `error` does not compile, and the message says to add `error`.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[derive(EncryptTarget)]
#[stash(plaintext = String)]
#[stash(path = "notes")]
struct Note {
    body: SealedValue,
    hash: EqualityTerm,
}

fn main() {}
