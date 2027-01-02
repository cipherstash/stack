//! The values that a query of a number takes. A query into a query
//! struct takes a number with its type, such as `18u32`, and the `let`
//! names no type. The query of the field alone, with `encrypt`, takes a
//! literal with no suffix, and a borrow of a number.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::OreTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::{op, Error, StackCipher};

#[path = "../support/query_structs.rs"]
mod query_structs;
use query_structs::{Age, EncryptedPerson};

/// The operand of `>=` on an age, with the ORE term of the query.
#[derive(QueryTarget)]
#[stash(plaintext = u32, satisfies(op::Gte = Age))]
struct AgeFloor {
    i: Path,
    ore: OreTerm<u32>,
}

async fn query_struct(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let keyset = cipher.default_keyset();
    let floor = keyset
        .encrypt_with(EncryptedPerson::AGE.query::<op::Gte>(), 18u32)
        .with_partition(TenantId(42u64))
        .await?;
    let _: AgeFloor = floor;
    Ok(())
}

fn query_of_the_field(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let age = 18u32;
    let _ = EncryptedPerson::AGE
        .query::<op::Gte>()
        .encrypt(18, &keyset)
        .with_partition(TenantId(42u64));
    let _ = EncryptedPerson::AGE
        .query::<op::Gte>()
        .encrypt(&age, &keyset)
        .with_partition(TenantId(42u64));
}

fn main() {}
