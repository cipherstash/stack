//! An order index takes a value of a type that has an order target of its
//! own. A boolean, an 8-bit integer, bytes, a uuid, and a nullable value
//! do not compile. A uuid does not compile even in a build where it is
//! `Orderable`.
use stack_encrypt::encrypt::{
    ciphertext, ope, ore, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::value::Uuid;
use stack_encrypt::{op, segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A boolean has two values.
    let _ = ciphertext().index(ore()).path(segment!("flag")).encrypt(true, keyset);

    // An 8-bit integer has 256 values.
    let _ = ciphertext().index(ope()).path(segment!("rank")).encrypt(7i8, keyset);

    // Bytes have no order that a query uses.
    let _ = ore_block().path(segment!("blob")).encrypt(vec![1u8, 2], keyset);

    // No ordering compares a uuid.
    let id = Uuid::new(uuid::Uuid::from_u128(7));
    let _ = ciphertext().index(ore()).path(segment!("id")).encrypt(id, keyset);

    // A null has no order term. A nullable value goes in a field of a record.
    let _ = ciphertext()
        .index(ore())
        .path(segment!("age"))
        .encrypt(Some(34u32), keyset);

    // A query of a boolean.
    let _ = ciphertext()
        .index(ore())
        .path(segment!("flag"))
        .query::<op::Lt>()
        .encrypt(true, keyset);
}

fn main() {}
