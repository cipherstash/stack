//! A declaration takes one bind. So a typed output has at most one label of
//! each kind. `label()` always has one label of each type to give.
use stack_encrypt::context::{label, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::segment;

fn declare() {
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(UniqueId(7u64)))
        .bind(label(UniqueId(8u64)));
}

fn main() {}
