//! A query struct stores the terms of a query, and may store its path. A
//! query is never decrypted, so its output has no sealed value. A field for
//! one does not compile, and the error points at the field.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::{op, SealedValue};

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::Email;

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Email))]
pub struct SealedEmailQuery {
    pub i: Path,
    pub sealed: SealedValue,
    pub hm: EqualityTerm,
}

fn main() {}
