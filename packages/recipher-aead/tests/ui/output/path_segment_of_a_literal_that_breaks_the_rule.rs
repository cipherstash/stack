//! A path segment made from a literal that breaks the rule does not compile
//! in a const item.

use recipher_aead::output::PathSegment;

const EMAIL: PathSegment = PathSegment::from_static("email ");

fn main() {
    let _ = EMAIL;
}
