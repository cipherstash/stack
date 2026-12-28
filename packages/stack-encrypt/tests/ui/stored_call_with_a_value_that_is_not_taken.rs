//! A stored call refuses a given value that the declaration does not take.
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

/// A token with a path alone. A token takes nothing from the caller.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "tokens")]
struct Token {
    sealed: SealedValue,
}

async fn case(cipher: &StackCipher<FakeDataKeySource>, note: Note) -> Result<(), Error> {
    let _ = note;
    let _token: Token = cipher
        .default_keyset()
        .encrypt_stored(String::from("sk_live_1234"))
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
