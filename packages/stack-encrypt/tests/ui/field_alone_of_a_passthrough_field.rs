//! The derive writes a field reference for each encrypted field. A
//! passthrough field is stored in the clear. It has no field reference.
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::EncryptedUser;

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _id: u64 = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::ID, 7u64)
        .await?;
    Ok(())
}

fn main() {}
