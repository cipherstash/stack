//! A stored call takes the values of one kind in one call, so a second
//! `with_partition` does not compile.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Error, SealedValue, StackCipher};

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

/// A note of the tenant and the row that the caller gives. The note
/// stores the tenant as a label, and not the row.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64>), bind(UniqueId<u64>))]
struct Note {
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

async fn case(cipher: &StackCipher<FakeDataKeySource>, note: Note) -> Result<(), Error> {
    let _ = note;
    let _note: Note = cipher
        .default_keyset()
        .encrypt_stored(String::from("call Ada"))
        .with_partition(TenantId(42u64))
        .with_partition(TenantId(43u64))
        .with_bind(UniqueId(7u64))
        .await?;
    Ok(())
}

fn main() {}
