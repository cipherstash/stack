//! `EncryptTarget` writes both ways of a stored struct with the typed half
//! only. So `DecryptSource` has nothing to write for it. The derive does
//! not compile, beside `EncryptTarget` or alone, and the message says to
//! derive `EncryptTarget` alone. A struct that the typed half refuses for
//! another reason gets that reason first.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::{DecryptSource, EncryptTarget};
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String, error = StoredError)]
struct BothNames {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(DecryptSource)]
#[stash(plaintext = String, error = StoredError)]
struct DecryptSourceAlone {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(DecryptSource)]
#[stash(plaintext = String, error = StoredError)]
struct TupleAlone(SealedValue);

fn main() {}
