//! The label fields of a stored struct are in the order of the labels:
//! the label of the partition, then the label of the bind. A struct with
//! the two fields in the other order is refused, with the order to write.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

type StoredError = ();

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
struct Note {
    body: SealedValue,
    row: UniqueId<u64>,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

fn main() {}
