//! A stored struct with no field of a label is built from an output with
//! no labels. An output with a label does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::{Encrypted, HList, Reader as _};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    sealed: SealedValue,
    hm: EqualityTerm,
}

fn read(output: Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]>) {
    let _ = output.transcode::<Email>();
}

fn main() {}
