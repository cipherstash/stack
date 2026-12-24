//! A JSON tree has the selectors and the order terms of the document, so no
//! index goes beside it. A query of equality or of a match over the
//! document does not compile either.
use stack_encrypt::encrypt::{equality, json_tree, Declaration as _};
use stack_encrypt::{op, segment};

fn main() {
    // No equality index beside a JSON tree.
    let _ = json_tree().index(equality());

    // No query of equality over a JSON tree.
    let _ = json_tree().path(segment!("profile")).query::<op::Eq>();

    // No query of a match over a JSON tree.
    let _ = json_tree().path(segment!("profile")).query::<op::Matches>();
}
