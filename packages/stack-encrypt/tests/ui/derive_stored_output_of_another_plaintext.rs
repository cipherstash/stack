//! A stored struct is built from an output of each plaintext it names. An
//! output of another plaintext does not compile.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::{Encrypted, HList, HNil, Reader as _};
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

fn read(output: Encrypted<u64, HList![EqualityTerm], HNil>) {
    let _ = output.transcode::<Email>();
}

fn main() {}
