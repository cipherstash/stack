//! The calls that the compiler refuses for the parts that the caller
//! gives.
//!
//! The values of a call must match the `given` parts of the declaration in
//! number, in type and in order. A call that lacks a value cannot run.
//! `tests/ui/pass/context_parts.rs` has the calls that compile.
use stack_encrypt::context::given;
use stack_encrypt::encrypt::{
    ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
};
use stack_encrypt::KeysetCipher;

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    // The declaration takes no partition from the caller.
    let _ = ciphertext()
        .partition(42u64)
        .encrypt("ada@example.com", keyset)
        .with_partition(42u64);

    // The declaration takes a partition from the caller, and no bind.
    let _ = ciphertext()
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_bind(42u64);

    // A value of another type.
    let _ = ciphertext()
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition("eu");

    // One value for two partitions.
    let _ = ciphertext()
        .partition(given::<&str>())
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition("eu");

    // Two values in the other order.
    let _ = ciphertext()
        .partition(given::<&str>())
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition((42u64, "eu"));

    // The partitions given twice.
    let _ = ciphertext()
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition(42u64)
        .with_partition(42u64);

    // A call with a value missing.
    let _ = ciphertext()
        .partition(given::<u64>())
        .bind(given::<u128>())
        .encrypt("ada@example.com", keyset)
        .with_partition(42u64)
        .pending();
}

fn main() {}
