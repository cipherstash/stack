//! A field alone is the only field of its record. So its record reads no
//! partition from a field: the caller gives it.
use stack_encrypt::context::{from_field, TenantId};
use stack_encrypt::encrypt::{
    ciphertext, equality, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::segment;

fn main() {
    let _email = record()
        .path(segment!("accounts"))
        .partition(from_field::<TenantId<u64>>("tenant"))
        .field_alone(
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email")),
        );
}
