//! A query runs on the index of the declaration that answers its operator.
//! An order index does not answer `op::Eq`, and the equality index answers
//! no ordering.
use stack_encrypt::encrypt::{ciphertext, equality, ore, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // An order index answers no equality.
    let _ = ciphertext().index(ore::<u32>()).path(segment!("age")).query::<op::Eq>();

    // The equality index answers no range.
    let _ = ciphertext()
        .index(equality())
        .path(segment!("age"))
        .query::<op::Between>();
}
