//! An order index over `T` takes a stated plaintext of `T` or `Option<T>`,
//! and nothing else. The terms of two types do not compare, so an index
//! over another type than the stated plaintext does not compile.
use stack_encrypt::encrypt::{ciphertext, ore, Declaration as _};

fn main() {
    let _ = ciphertext().of::<i64>().index(ore::<u32>());
    let _ = ciphertext().of::<Option<i64>>().index(ore::<u32>());
}
