//! The calls that the compiler refuses for the components that the caller
//! gives.
//!
//! The components of a call must match the `given` components of the declaration in
//! type. A call that lacks a component cannot run.
//! `tests/ui/pass/context_components.rs` has the calls that compile.
use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, KeysetCipher};

fn calls<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    // The declaration takes no partition from the caller.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(42u64));

    // The declaration takes a partition from the caller, and no bind.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(42u64));

    // A value with no name.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(42u64);

    // A tenant ID with a value of another type.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId("acme"));

    // A unique ID for a partition.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(UniqueId(42u64));

    // The partition given twice.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(42u64))
        .with_partition(TenantId(42u64));

    // A call with a component missing.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(42u64))
        .pending();
}

fn main() {}
