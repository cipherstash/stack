//! A typed output gives a label only of a type in its list.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::output::{Encrypted, HList, HNil};

fn read(stored: Encrypted<u64, HNil, HList![TenantId<u64>]>) {
    let _: &UniqueId<u64> = stored.label();
}

fn main() {}
