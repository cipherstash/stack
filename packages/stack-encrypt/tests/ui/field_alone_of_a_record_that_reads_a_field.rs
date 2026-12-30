//! A field alone is the only field of its record. So its record reads no
//! partition and no bind from a field: the caller gives each one.
use stack_encrypt::context::{from_field, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, equality, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::segment;

fn main() {
    let _email = record()
        .path(segment!("accounts"))
        .bind(from_field::<UniqueId<u64>>("id"))
        .field_alone(
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email")),
        );
}
