//! A declaration gives at most one label of each kind. So a stored struct
//! with a `path` and two `TenantId<u64>` fields does not compile. Without
//! a `path`, the visitor fills both fields from an output with two tenants.
use stack_encrypt::context::TenantId;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64>))]
struct Note {
    body: SealedValue,
    tenant: TenantId<u64>,
    other_tenant: TenantId<u64>,
}

fn main() {}
