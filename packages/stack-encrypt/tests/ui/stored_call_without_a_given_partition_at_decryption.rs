//! A stored decrypt call must give each `given` partition that is not a label.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Error, SealedValue, StackCipher};

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

/// A draft of the tenant that the caller gives. The draft does not store
/// the tenant.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "drafts", partition(TenantId<u64>))]
struct Draft {
    sealed: SealedValue,
}

async fn case(cipher: &StackCipher<FakeDataKeySource>, draft: Draft) -> Result<(), Error> {
    let _text: String = cipher.decrypt_stored(draft).await?;
    Ok(())
}

fn main() {}
