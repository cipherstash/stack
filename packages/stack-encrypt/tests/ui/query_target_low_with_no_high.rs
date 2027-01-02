//! A range query struct marks the field of each bound: `#[stash(low)]` and
//! `#[stash(high)]`. A `low` with no `high` does not compile.
use stack_encrypt::index::OreTerm;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;

#[path = "support/query_structs.rs"]
mod query_structs;

#[derive(QueryTarget)]
#[stash(plaintext = (u32, u32), satisfies(stack_encrypt::op::Between = query_structs::Age))]
pub struct AgeRange {
    pub i: Path,
    #[stash(low)]
    pub lo: OreTerm<u32>,
    pub hi: OreTerm<u32>,
}

fn main() {}
