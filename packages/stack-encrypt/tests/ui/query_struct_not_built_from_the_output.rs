//! A query struct is built from the terms that its query derives. `AgeQuery`
//! states that it answers `op::Lt` on an age. The query of `op::Lt` derives
//! an ORE term, and the one term field of `AgeQuery` takes an equality
//! term. So the call does not compile: "`AgeQuery` is not built from the
//! output `EncryptedQuery<HCons<OreTerm<u32>, HNil>>`".
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::EncryptedPerson;

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _operand = cipher
        .default_keyset()
        .encrypt_with(EncryptedPerson::AGE.query::<op::Lt>(), 30u32)
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
