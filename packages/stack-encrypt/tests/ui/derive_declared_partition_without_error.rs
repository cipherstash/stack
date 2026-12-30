//! A stored struct with a partition names its error. A struct with
//! `partition(..)` and no `error` does not compile, and the message says to
//! add `error`.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[derive(EncryptTarget)]
#[stash(plaintext = String)]
#[stash(partition(TenantId<u64>))]
struct Note {
    body: SealedValue,
    hash: EqualityTerm,
}

fn main() {}
