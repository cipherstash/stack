//! An encrypt call of one plaintext into a `Vec` of stored structs does
//! not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Error, SealedValue, StackCipher};

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

/// A note of the tenant that the caller gives.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64>))]
struct Note {
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _notes: Vec<Note> = cipher
        .default_keyset()
        .encrypt_stored(String::from("call Ada"))
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
