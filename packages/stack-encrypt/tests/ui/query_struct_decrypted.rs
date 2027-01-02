//! A query struct has no sealed value, so nothing decrypts it. The query
//! of a field is not a declaration, so `decrypt_with` does not take it.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::{EmailQuery, EncryptedPerson};

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let operand: EmailQuery = cipher
        .default_keyset()
        .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
        .with_partition(TenantId(42u64))
        .await?;
    let _email: String = cipher
        .decrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), operand)
        .expect(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
