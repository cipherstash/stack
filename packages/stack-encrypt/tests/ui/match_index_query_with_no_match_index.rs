//! A query of `op::Matches` runs on the match index. A declaration with the
//! equality index and an order index, and no match index, has no query of
//! `op::Matches`.
use stack_encrypt::encrypt::{ciphertext, equality, ore, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    let _ = ciphertext()
        .index(equality())
        .index(ore::<String>())
        .path(segment!("name"))
        .query::<op::Matches>();
}
