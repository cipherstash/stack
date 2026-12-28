//! A stated plaintext is the owned Rust type of one kind. A `&str` is
//! stored as a `String`, so `String` is the type to state. A `u8` alone is
//! not a scalar, so `uint8` cannot be stated.
use stack_encrypt::encrypt::ciphertext;

fn main() {
    let _ = ciphertext().of::<&str>();
    let _ = ciphertext().of::<u8>();
}
