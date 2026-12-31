//! A field alone is encrypted from the plaintext of its field. The email
//! is a `String`, and not a `u32`.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::{Email, EncryptedUser};

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::EMAIL, 42u32)
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
