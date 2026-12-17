//! A term is never derived under a bind. So a term alone takes no bind,
//! and neither does a query.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // A term alone.
    let _ = equality().path(segment!("email")).bind(UniqueId(1u128));

    // A term alone, after a partition.
    let _ = equality()
        .path(segment!("email"))
        .partition(TenantId(7u64))
        .bind(UniqueId(1u128));

    // A query.
    let _ = ciphertext()
        .index(equality())
        .path(segment!("email"))
        .query::<op::Eq>()
        .bind(UniqueId(1u128));
}
