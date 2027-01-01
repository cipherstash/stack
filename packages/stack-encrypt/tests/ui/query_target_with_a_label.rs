//! A query struct stores no label: a query is never decrypted, so it has
//! no label to check. A field for a label does not compile. The error
//! points at the field.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::op;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;

#[path = "support/query_structs.rs"]
mod query_structs;
use query_structs::Email;

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Email))]
pub struct TenantEmailQuery {
    pub i: Path,
    pub tenant: TenantId<u64>,
    pub hm: EqualityTerm,
}

fn main() {}
