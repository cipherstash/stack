//! A stored struct with no `path` has no declaration.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::Declared;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    sealed: SealedValue,
    hm: EqualityTerm,
}

fn main() {
    let _ = <Email as Declared<String>>::declaration();
}
