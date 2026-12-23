//! A query runs on the index of the declaration that answers its operator.
//! The match index answers `op::Matches` and no other operator. So a
//! declaration with only the match index has no query of equality or of
//! an ordering.
use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // The match index answers no equality.
    let _ = ciphertext().index(matching()).path(segment!("name")).query::<op::Eq>();

    // The match index answers no ordering.
    let _ = ciphertext().index(matching()).path(segment!("name")).query::<op::Lt>();

    // The match index answers no range.
    let _ = ciphertext()
        .index(matching())
        .path(segment!("name"))
        .query::<op::Between>();
}
