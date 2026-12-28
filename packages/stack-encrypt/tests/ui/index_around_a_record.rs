//! A record takes no index. An index goes on the ciphertext of a field,
//! before its path. So the typed output of a record has no term of its
//! own.
use stack_encrypt::encrypt::{ciphertext, equality, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::segment;

fn main() {
    let _ = record()
        .path(segment!("users"))
        .field("email", ciphertext().path(segment!("email")))
        .index(equality());
}
