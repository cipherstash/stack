//! The calls of a record that the compiler refuses for their order.
//!
//! The calls go in one order: the paths of the record, if it has any,
//! then its partition, then its bind, then its fields.
//! `tests/ui/pass/records.rs` has the records that compile.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::{segment, KeysetCipher};

fn main() {
    let email = ciphertext().path(segment!("email"));

    // A field on a declaration that is not a record.
    let _ = ciphertext().field("email", email);

    // A path after the partition of a record with no path.
    let _ = record()
        .partition(TenantId(42u64))
        .path(segment!("users"));

    // A path after the bind of a record with no path.
    let _ = record().bind(UniqueId(9u64)).path(segment!("users"));

    // A path after a field of a record with no path.
    let _ = record().field("email", email).path(segment!("users"));

    // A second partition of a record with no path.
    let _ = record()
        .partition(TenantId(42u64))
        .partition(TenantId(43u64));

    // A partition after the bind of a record with no path.
    let _ = record().bind(UniqueId(9u64)).partition(TenantId(42u64));

    // A second bind of a record with no path.
    let _ = record().bind(UniqueId(9u64)).bind(UniqueId(10u64));

    // A path after a field.
    let _ = record()
        .path(segment!("users"))
        .field("email", email)
        .path(segment!("org"));

    // A partition after a field.
    let _ = record()
        .path(segment!("users"))
        .field("email", email)
        .partition(TenantId(42u64));

    // A bind after a field.
    let _ = record()
        .path(segment!("users"))
        .field("email", email)
        .bind(UniqueId(9u64));

    // A path after the partition of a record.
    let _ = record()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .path(segment!("org"));

    // A partition after the bind of a record.
    let _ = record()
        .path(segment!("users"))
        .bind(UniqueId(9u64))
        .partition(TenantId(42u64));

    // A second partition.
    let _ = record()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .partition(TenantId(43u64));
}

/// A record with no field does not encrypt.
fn a_record_with_no_field<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let _ = record().encrypt(7u64, keyset);
    let _ = record().partition(TenantId(42u64)).encrypt(7u64, keyset);
    let _ = record().bind(UniqueId(9u64)).encrypt(7u64, keyset);
    let _ = record().path(segment!("users")).encrypt(7u64, keyset);
    let _ = record()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .encrypt(7u64, keyset);
}
