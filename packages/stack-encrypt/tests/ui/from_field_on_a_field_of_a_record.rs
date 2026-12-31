//! A value read from a field is for the partition or the bind of a record.
//! A field of a record has none of its own: the record reads the field
//! once, for every other field.
use stack_encrypt::context::{from_field, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::segment;

fn main() {
    let _ = record()
        .path(segment!("accounts"))
        .field("id", passthrough().of::<u64>())
        .field(
            "email",
            ciphertext()
                .of::<String>()
                .path(segment!("email"))
                .bind(from_field::<UniqueId<u64>>("id")),
        );
}
