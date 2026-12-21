//! A declaration has at most one index for each operator. A query of the
//! operator would have two indexes to choose from, and the choice decides
//! what the query reveals. The error names the operator.
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // Two equality indexes both answer `op::Eq`.
    let _ = ciphertext().index(equality()).index(equality());

    // The same, with a path after them.
    let _ = ciphertext()
        .index(equality())
        .index(equality())
        .path(segment!("email"));
}
