//! A call of `declaration()` names the plaintext, even for a struct with
//! one plaintext. Every type has a hidden impl of `Declared`, so two impls
//! apply to `Note::declaration()`.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::Declared;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes")]
struct Note {
    sealed: SealedValue,
    hm: EqualityTerm,
}

fn main() {
    let _ = Note::declaration();
}
