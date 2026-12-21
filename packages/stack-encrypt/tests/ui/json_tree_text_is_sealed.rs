//! Only stack-encrypt implements `DocumentText`, the types that a JSON tree
//! decrypts into. Its supertrait is sealed. So code outside the crate
//! cannot make a type of its own into one, and a decrypt into that type
//! does not compile.

use stack_encrypt::encrypt::operations::DocumentText;

struct Profile;

impl DocumentText for Profile {}

fn main() {}
