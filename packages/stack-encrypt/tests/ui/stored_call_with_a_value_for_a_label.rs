//! A stored decrypt call takes no given value for a label: it takes `expect`.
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
    let _text: String = cipher
        .decrypt_stored(note)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(7u64))
        .await?;
    Ok(())
}

fn main() {}
