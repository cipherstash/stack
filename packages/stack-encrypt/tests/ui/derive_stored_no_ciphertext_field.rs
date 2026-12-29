//! A stored struct stores one sealed value. A struct with no field whose
//! type stores the sealed value does not compile.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    hm: EqualityTerm,
}

fn main() {}
