//! A declaration takes at most four `given` parts of one kind.
//!
//! A call takes the values of one kind as one value or as a tuple of up
//! to four. So the fifth `given` partition does not compile, and the fifth
//! `given` bind does not. The error is at the line that declares the part.
//! `tests/ui/pass/context_parts.rs` has a declaration with four of each.
use stack_encrypt::context::given;
use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, PartitionDeclaration as _};

fn main() {
    // A fifth partition from the caller.
    let _ = ciphertext()
        .partition(given::<u8>())
        .partition(given::<u16>())
        .partition(given::<u32>())
        .partition(given::<u64>())
        .partition(given::<u128>());

    // A fifth bind from the caller.
    let _ = ciphertext()
        .bind(given::<u8>())
        .bind(given::<u16>())
        .bind(given::<u32>())
        .bind(given::<u64>())
        .bind(given::<u128>());

    // A value of the declaration between the given parts is not counted.
    // The fifth given partition is still refused.
    let _ = ciphertext()
        .partition(given::<u8>())
        .partition(given::<u16>())
        .partition(7u64)
        .partition(given::<u32>())
        .partition(given::<u64>())
        .partition(given::<u128>());
}
