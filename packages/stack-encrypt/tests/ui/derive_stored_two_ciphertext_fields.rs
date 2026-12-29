//! A stored struct stores one sealed value. A second field whose type
//! stores the sealed value does not compile.
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    sealed: SealedValue,
    again: SealedValue,
}

fn main() {}
