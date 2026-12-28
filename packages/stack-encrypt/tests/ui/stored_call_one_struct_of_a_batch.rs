//! An encrypt call of a `Vec` of plaintexts into one stored struct does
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
    let _note: Note = cipher
        .default_keyset()
        .encrypt_stored(vec![String::from("call Ada"), String::from("call Grace")])
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
