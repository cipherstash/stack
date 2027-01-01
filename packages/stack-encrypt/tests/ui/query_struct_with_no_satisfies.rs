//! An age has an ORE index, and an ORE index of an integer answers
//! `op::Eq`. So the age has a query of `op::Eq`. No query struct states
//! that it answers `op::Eq` on an age, so a query of it into a query
//! struct does not compile. The tree route of the same query compiles.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::EncryptedPerson;

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let keyset = cipher.default_keyset();
    let _tree = EncryptedPerson::AGE
        .query::<op::Eq>()
        .encrypt(36u32, &keyset)
        .with_partition(TenantId(42u64))
        .await?;
    let _operand = keyset
        .encrypt_with(EncryptedPerson::AGE.query::<op::Eq>(), 36u32)
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
