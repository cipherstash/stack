//! A query of one operator derives one term, so a query struct has one
//! term field. A second term field does not compile. A range marks its
//! two term fields `#[stash(low)]` and `#[stash(high)]`.
use stack_encrypt::index::OreTerm;
use stack_encrypt::op;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::Age;

#[derive(QueryTarget)]
#[stash(plaintext = (u32, u32), satisfies(op::Between = Age))]
pub struct AgeRange {
    pub i: Path,
    pub lo: OreTerm<u32>,
    pub hi: OreTerm<u32>,
}

fn main() {}
