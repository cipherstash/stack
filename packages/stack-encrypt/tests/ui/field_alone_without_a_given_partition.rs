//! A field alone takes the partition that its record takes from the
//! caller: `with_partition` at encryption, and `expect` for a label at
//! decryption. A call that lacks it does not compile.
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::{Email, EncryptedUser};

async fn encrypt(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
        .await?;
    Ok(())
}

async fn decrypt(cipher: &StackCipher<FakeDataKeySource>, email: Email) -> Result<(), Error> {
    let _email: String = cipher.decrypt_with(EncryptedUser::EMAIL, email).await?;
    Ok(())
}

fn main() {}
