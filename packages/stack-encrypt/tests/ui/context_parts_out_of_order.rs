//! The chains of context parts that the compiler refuses.
//!
//! The parts go in one order: the paths, then the partitions, then the
//! binds. A value in the clear takes no part. `tests/ui/pass/context_parts.rs`
//! has the chains that compile.
use stack_encrypt::encrypt::{
    ciphertext, passthrough, BindDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
};
use stack_encrypt::{nonempty, segment};

fn main() {
    // A path after a partition.
    let _ = ciphertext()
        .partition(nonempty!("tenant-a"))
        .path(segment!("users"));

    // A path after a bind.
    let _ = ciphertext().bind(42u64).path(segment!("users"));

    // A partition after a bind.
    let _ = ciphertext().bind(42u64).partition(nonempty!("tenant-a"));

    // Any part on a value in the clear.
    let _ = passthrough().path(segment!("users"));
    let _ = passthrough().partition(nonempty!("tenant-a"));
    let _ = passthrough().bind(42u64);

    // Text that is not proven non-empty.
    let _ = ciphertext().partition("tenant-a");
    let _ = ciphertext().bind("record-7");
}
