//! The terms of the output are in the order of the fields that store them. An output
//! with its terms in another order does not compile.
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::{Encrypted, HList, HNil, Reader as _};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct TextOrd {
    sealed: SealedValue,
    hm: EqualityTerm,
    ob: OreBlockTerm<String>,
}

fn read(output: Encrypted<String, HList![OreBlockTerm<String>, EqualityTerm], HNil>) {
    let _ = output.transcode::<TextOrd>();
}

fn main() {}
