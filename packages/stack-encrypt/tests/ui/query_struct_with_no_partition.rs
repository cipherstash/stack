//! The query of a field takes the partition of its record. A call that
//! gives no tenant cannot be awaited.
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::EncryptedPerson;

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _operand = cipher
        .default_keyset()
        .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
        .await?;
    Ok(())
}

fn main() {}
