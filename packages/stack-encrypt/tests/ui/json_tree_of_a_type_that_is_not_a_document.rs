//! `of` states a document: a `serde_json::Value`, a `JsonPlaintext`, a
//! value inside `AsJson`, or an `Option` of one. A `String` is not a
//! document.
use stack_encrypt::encrypt::json_tree;

fn main() {
    let _ = json_tree().of::<String>();
}
