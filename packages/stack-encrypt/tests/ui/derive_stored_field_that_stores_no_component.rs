//! The type of each field says which encrypted component the field stores. A
//! field whose type stores no component does not compile. The message names
//! the components, and the default that such a field takes.
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    sealed: SealedValue,
    name: String,
}

fn main() {}
