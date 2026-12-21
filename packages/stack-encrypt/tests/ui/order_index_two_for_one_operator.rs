//! A declaration has at most one index for each operator. Every order
//! index answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and
//! `op::Between`. So a declaration takes one of them. The compiler gives
//! one error for two order indexes, and not one for each operator.
use stack_encrypt::encrypt::{ciphertext, equality, ope, ore, ore_block, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // ORE and OPE.
    let _ = ciphertext().index(ore()).index(ope());

    // ORE and block ORE.
    let _ = ciphertext().index(ore()).index(ore_block());

    // OPE and block ORE, after the equality index, with a path after them.
    let _ = ciphertext()
        .index(equality())
        .index(ope())
        .index(ore_block())
        .path(segment!("age"));
}
