//! The match index tokenizes text. So it takes a stated plaintext of
//! `String` or `Option<String>`, and nothing else.
use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _};

fn main() {
    let _ = ciphertext().of::<u32>().index(matching());
    let _ = ciphertext().of::<Option<Vec<u8>>>().index(matching());
}
