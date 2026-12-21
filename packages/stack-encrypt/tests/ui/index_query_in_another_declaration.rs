//! A query takes one value, and the compiler checks the type of that value
//! against the index. So a query goes into no other declaration: it is not
//! the declaration of each element of a sequence, not a field of a record,
//! and not an index. A query takes no index of its own.
use stack_encrypt::context::TenantId;
use stack_encrypt::encrypt::{
    ciphertext, equality, record, sequence, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::{op, segment};

fn main() {
    let tag = || ciphertext().index(equality()).path(segment!("tags"));

    // The declaration of each element of a sequence.
    let _ = sequence().each(tag().query::<op::Eq>());

    // The same, with a partition.
    let _ = sequence().each(tag().partition(TenantId(7u64)).query::<op::Eq>());

    // A field of a record.
    let _ = record()
        .path(segment!("users"))
        .field("tags", tag().query::<op::Eq>());

    // An index.
    let _ = ciphertext().index(tag().query::<op::Eq>());

    // A query with an index of its own.
    let _ = tag().query::<op::Eq>().index(equality());
}
