//! `PrivateTrait` is in a public module, and code outside the crate must
//! not be able to name it. A crate that could name it could implement
//! every trait that has it as a supertrait.

use stack_encrypt::__private::PrivateTrait;

struct Mine;

impl PrivateTrait for Mine {}

fn main() {}
