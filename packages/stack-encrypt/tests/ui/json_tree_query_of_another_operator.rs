//! A JSON tree has a query of `op::Contains`, `op::ContainedBy`, and
//! `op::AtPath` of `op::Eq`, `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, or
//! `op::Between`. So a query of another operator does not compile.
use stack_encrypt::encrypt::{json_tree, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // Equality of the whole document: ask for its members with `op::Contains`.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::Eq>();

    // A JSON tree has no match index.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::Matches>();

    // The JSON index derives no match term at a leaf.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Matches>>();
}
