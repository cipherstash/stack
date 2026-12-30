//! A field of a stored record takes the partition and the bind of its
//! record. A field type that states a partition or a bind of its own does
//! not compile as the type of a field. Here the partition of `Notes` is
//! not a label, so no label check refuses the field first.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// A note under the partition of its tenant.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "notes", partition(TenantId<u64>))]
struct Notes {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    notes: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users")]
struct EncryptedUser {
    notes: Notes,
}

fn main() {}
