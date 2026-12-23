//! A declaration has at most one index for each operator. The match index
//! answers `op::Matches`, so a declaration takes one match index. The
//! options of the index do not change that.
use stack_encrypt::encrypt::{ciphertext, equality, matching, short_words, Declaration as _};
use stack_encrypt::segment;

fn main() {
    // Two match indexes with the same options.
    let _ = ciphertext().index(matching()).index(matching());

    // Two match indexes with other options, after the equality index, with
    // a path after them.
    let _ = ciphertext()
        .index(equality())
        .index(matching())
        .index(matching().with_filter(short_words()))
        .path(segment!("name"));
}
