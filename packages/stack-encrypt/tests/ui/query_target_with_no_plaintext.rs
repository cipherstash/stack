//! A query struct states the plaintext of its query: the type of the
//! value that the call takes. A struct with no `plaintext` does not
//! compile.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::op;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::Email;

#[derive(QueryTarget)]
#[stash(satisfies(op::Eq = Email))]
pub struct EmailQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}

fn main() {}
