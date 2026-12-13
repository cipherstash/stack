//! The values that the compiler refuses as a partition or as a bind.
//!
//! A partition is a `TenantId`. A bind is a `UniqueId`. Each has a value
//! that is never empty, or the caller gives it.
//! `tests/ui/pass/context_components.rs` has the components that compile.
use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // A value with no name.
    let _ = ciphertext().path(segment!("users")).partition(42u64);
    let _ = ciphertext().path(segment!("users")).bind(9u128);

    // A unique ID as a partition.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(UniqueId(42u64));
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<UniqueId<u64>>());

    // A tenant ID as a bind.
    let _ = ciphertext().path(segment!("users")).bind(TenantId(42u64));
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(given::<TenantId<u64>>());

    // A value that can be empty, in the declaration.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId("acme"));
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(UniqueId(String::from("record-7")));

    // A given value with no name.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<u64>());
}
