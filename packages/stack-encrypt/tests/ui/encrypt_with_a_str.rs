//! `encrypt_with` takes a declaration, or a field reference such as
//! `EncryptedUser::EMAIL`. The name of a field is neither.
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::Email;

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with("email", String::from("ada@example.com"))
        .await?;
    Ok(())
}

fn main() {}
