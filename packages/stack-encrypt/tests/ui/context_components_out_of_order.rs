//! The chains of context components that the compiler refuses.
//!
//! The components go in one order: one or more paths, then at most one
//! partition, then at most one bind. A value in the clear takes no component.
//! `tests/ui/pass/context_components.rs` has the chains that compile.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // A partition with no path before it.
    let _ = ciphertext().partition(TenantId(42u64));

    // A bind with no path before it.
    let _ = ciphertext().bind(UniqueId(42u64));

    // A second partition.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .partition(TenantId(43u64));

    // A second bind.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(UniqueId(42u64))
        .bind(UniqueId(43u64));

    // A path after a partition.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .path(segment!("email"));

    // A path after a bind.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(UniqueId(42u64))
        .path(segment!("email"));

    // A partition after a bind.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(UniqueId(42u64))
        .partition(TenantId(42u64));

    // Any component on a value in the clear.
    let _ = passthrough().path(segment!("users"));
    let _ = passthrough().partition(TenantId(42u64));
    let _ = passthrough().bind(UniqueId(42u64));
}
