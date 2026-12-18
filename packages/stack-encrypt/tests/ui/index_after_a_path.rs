//! The index goes on `ciphertext()`, before the path. Each path and each
//! partition after it is a component of the ciphertext and of the term. A
//! bind after it is a component of the ciphertext only. An index after a
//! path would get a context that the ciphertext does not have.
use stack_encrypt::context::TenantId;
use stack_encrypt::encrypt::{ciphertext, equality, passthrough, sequence, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // After a path.
    let _ = ciphertext().path(segment!("email")).index(equality());

    // After a partition.
    let _ = ciphertext()
        .path(segment!("email"))
        .partition(TenantId(7u64))
        .index(equality());

    // A value in the clear has no index.
    let _ = passthrough().index(equality());

    // A term alone takes no index.
    let _ = equality().index(equality());

    // A sequence takes no index: the index goes on the ciphertext inside
    // `each(..)`.
    let _ = sequence().each(ciphertext()).index(equality());
}
