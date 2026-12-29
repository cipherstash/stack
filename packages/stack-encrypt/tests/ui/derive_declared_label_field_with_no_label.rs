//! A field of the type `TenantId<u64>` stores a label: a labelled partition
//! or bind of its kind. A stored struct whose partition is not a label does
//! not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(TenantId<u64>))]
struct Note {
    body: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

fn main() {}
