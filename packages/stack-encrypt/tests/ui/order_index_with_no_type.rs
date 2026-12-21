//! An order index names the type of its value: `ore::<u32>()`. The
//! compiler does not take the type from a value, so `ore()` alone does not
//! compile. A literal would give an `i32`, and a field of a record gives
//! no type at all.
use stack_encrypt::encrypt::{
    ciphertext, ore, record, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A value with a type.
    let _ = ciphertext().index(ore()).path(segment!("age")).encrypt(34u32, keyset);
}

// The compiler gives one such error in each function, so the record has a
// function of its own.
fn users() {
    // A field of a record.
    let _ = record()
        .path(segment!("users"))
        .field("age", ciphertext().index(ore()).path(segment!("age")));
}

fn main() {}
