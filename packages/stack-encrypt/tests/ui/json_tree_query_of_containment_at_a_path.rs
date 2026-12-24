//! `op::AtPath` applies an operator that compares one value at a path.
//! Containment compares whole documents. So `op::AtPath<op::Contains>` is
//! not an operator. A JSON tree has no query of it.
use stack_encrypt::encrypt::{json_tree, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Contains>>();
}
