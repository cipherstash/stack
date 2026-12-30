//! Each term field adds its index to the declaration of a stored struct
//! with a `path`. A declaration refuses two indexes that answer one
//! operator. So two fields of one kind of term do not compile with a
//! `path`, although the visitor takes both terms.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "emails")]
struct Email {
    sealed: SealedValue,
    hm: EqualityTerm,
    also_hm: EqualityTerm,
}

fn main() {}
