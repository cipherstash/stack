//! A query struct may store the path of its query in one field. A second
//! path field does not compile. The error points at the second field.
use stack_encrypt::index::EqualityTerm;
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
    pub again: Path,
    pub hm: EqualityTerm,
}

fn main() {}
