//! A field alone is encrypted into a stored type that is built from its
//! output. An age is not built from the output of an email.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::{Age, EncryptedUser};

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _age: Age = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
