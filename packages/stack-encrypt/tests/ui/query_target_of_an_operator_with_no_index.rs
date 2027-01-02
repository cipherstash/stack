//! `EmailMatchQuery` states that it is the query struct of `op::Matches`
//! on an email. The email has an equality index only, so its field
//! reference has no query of `op::Matches`. The derive does not see the
//! indexes of `Email`, so the struct compiles. The query does not.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::{DefaultMatch, MatchTerms};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::{op, Error, StackCipher};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::{Email, EncryptedPerson};

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Matches = Email))]
pub struct EmailMatchQuery {
    pub i: Path,
    pub bf: MatchTerms<DefaultMatch>,
}

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _operand = cipher
        .default_keyset()
        .encrypt_with(EncryptedPerson::EMAIL.query::<op::Matches>(), "ada")
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
