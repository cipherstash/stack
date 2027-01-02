//! `of` states a document that is present or absent: a document, or one
//! `Option` of one. An `Option` of an `Option` is refused, because the
//! stored tree has no place for the inner `None`.
use stack_encrypt::encrypt::json_tree;

fn main() {
    let _ = json_tree().of::<Option<Option<serde_json::Value>>>();
}
