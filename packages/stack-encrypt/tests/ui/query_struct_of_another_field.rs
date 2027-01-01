//! The stored type of a field says which query struct answers an
//! operator. An email is compared with `=` through an `EmailQuery`, so a
//! `let` that names the `AgeQuery` of an age does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::{AgeQuery, EncryptedPerson};

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _operand: AgeQuery = cipher
        .default_keyset()
        .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
