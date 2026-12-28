//! The fields that a record refuses.
//!
//! A path is a label as a whole, or not at all. The path of a field is
//! the path of its record, then its own. A field has no `given` value of
//! its own. A ciphertext field has a path of its own. A partition or a
//! bind on a record is the partition or the bind of every field, so each
//! field must take it.
//! `tests/ui/pass/records.rs` has the records that compile.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::segment;

fn main() {
    let email = ciphertext().path(segment!("email"));

    // A field with a labelled path, in a record with a path that is not.
    let _ = record()
        .path(segment!("users"))
        .field("email", ciphertext().path(label(segment!("email"))));

    // A field with a path that is not a label, in a record with one that
    // is.
    let _ = record().path(label(segment!("users"))).field("email", email);

    // The same, with a bind over the path of the field.
    let _ = record()
        .path(label(segment!("users")))
        .field("email", email.bind(UniqueId(9u64)));

    // A field with a `given` partition of its own.
    let _ = record()
        .path(segment!("users"))
        .field("email", email.partition(given::<TenantId<u64>>()));

    // A field with a `given` bind of its own.
    let _ = record()
        .path(segment!("users"))
        .field("email", email.bind(given::<UniqueId<u128>>()));

    // A field with a partition of its own, in a record with a partition.
    let _ = record()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .field("email", email.partition(TenantId(43u64)));

    // A field with a bind of its own, in a record with a partition. A
    // bind is after every partition.
    let _ = record()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .field("email", email.bind(UniqueId(9u64)));

    // A field with a bind of its own, in a record with a bind.
    let _ = record()
        .path(segment!("users"))
        .bind(UniqueId(9u64))
        .field("email", email.bind(UniqueId(10u64)));

    // A ciphertext field with no path of its own. Two such fields of one
    // record would have one context.
    let _ = record().path(segment!("users")).field("email", ciphertext());

    // A ciphertext field with no path, in a record with no path. The field
    // would have no path at all.
    let _ = record().field("email", ciphertext());

    // A record as a field of a record.
    let user = record().path(segment!("users")).field("email", email);
    let _ = record().path(segment!("teams")).field("lead", user);
}
