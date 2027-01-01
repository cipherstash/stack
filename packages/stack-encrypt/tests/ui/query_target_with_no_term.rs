//! A query of one operator derives one term, so a query struct has one
//! term field. A struct with a path field alone does not compile.
use stack_encrypt::op;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::Email;

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Email))]
pub struct EmailQuery {
    pub i: Path,
}

fn main() {}
