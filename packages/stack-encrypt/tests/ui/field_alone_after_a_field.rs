//! A field alone is the only field of its record. `field_alone` after a
//! field does not compile.
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::segment;

fn main() {
    let _email = record()
        .path(segment!("users"))
        .field("id", passthrough().of::<u64>())
        .field_alone(ciphertext().of::<String>().path(segment!("email")));
}
