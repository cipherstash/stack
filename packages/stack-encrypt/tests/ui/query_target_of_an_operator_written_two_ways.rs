//! The derive reads the text of a type, not the type. `op::Eq` and
//! `stack_encrypt::op::Eq` are one operator written two ways. The derive
//! refuses them, with a message that says to write the operator one way.
// The derive refuses the struct, so nothing reads `op`.
#[allow(unused_imports)]
use stack_encrypt::op;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::index::EqualityTerm;

#[path = "support/query_structs.rs"]
mod query_structs;

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = query_structs::Email))]
#[stash(satisfies(stack_encrypt::op::Eq = query_structs::Age))]
pub struct AnyEquality {
    pub i: Path,
    pub hm: EqualityTerm,
}

fn main() {}
