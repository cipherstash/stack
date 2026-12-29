//! An order index has no term for a null. So a field of an order term does
//! not compile for a plaintext that can be null.
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = Option<String>, error = StoredError)]
struct TextOrd {
    sealed: SealedValue,
    hm: EqualityTerm,
    ob: OreBlockTerm<String>,
}

fn main() {}
