//! A labelled partition is stored in a field. A stored struct with no
//! field for its label does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64>))]
struct Note {
    body: SealedValue,
    hash: EqualityTerm,
}

fn main() {}
