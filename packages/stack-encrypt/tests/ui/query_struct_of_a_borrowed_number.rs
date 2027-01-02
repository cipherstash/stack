//! A query into a query struct takes a value of the plaintext that the
//! struct states, or a borrowed text or byte string. A borrow of a number
//! is not one, so the query of `&18u32` does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::OreTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::{Age, EncryptedPerson};

/// The operand of `>=` on an age, with the ORE term of the query.
#[derive(QueryTarget)]
#[stash(plaintext = u32, satisfies(op::Gte = Age))]
struct AgeFloor {
    i: Path,
    ore: OreTerm<u32>,
}

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let keyset = cipher.default_keyset();
    let age = 18u32;
    let _floor = keyset
        .encrypt_with(EncryptedPerson::AGE.query::<op::Gte>(), &age)
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
