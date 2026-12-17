//! A query runs on the index of the declaration that answers its operator.
//! A declaration with no such index has no `query::<Op>()`.
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // A ciphertext with no index.
    let _ = ciphertext().path(segment!("email")).query::<op::Eq>();

    // The equality index answers `op::Eq`, and no ordering.
    let _ = ciphertext()
        .index(equality())
        .path(segment!("age"))
        .query::<op::Lt>();
}
