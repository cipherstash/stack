//! The query struct of an email states that it is encrypted from a
//! `String`. A number is not one, so a query of a number into it does not
//! compile. The query of the field refuses the number too.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::EncryptedPerson;

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let keyset = cipher.default_keyset();
    let _operand = keyset
        .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), 42u32)
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
