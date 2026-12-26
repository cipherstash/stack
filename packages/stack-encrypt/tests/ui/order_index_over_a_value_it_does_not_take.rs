//! An order index is declared over a type that has an order target of its
//! own. A boolean, an 8-bit integer, bytes, a uuid, a nullable value, and
//! a reference do not compile. A uuid does not compile even in a build
//! where it is `Orderable`.
use stack_encrypt::encrypt::{
    ciphertext, ope, ore, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::value::Uuid;
use stack_encrypt::{op, segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A boolean has two values.
    let _ = ciphertext().index(ore::<bool>()).path(segment!("flag")).encrypt(true, keyset);

    // An 8-bit integer has 256 values.
    let _ = ciphertext().index(ope::<i8>()).path(segment!("rank")).encrypt(7i8, keyset);

    // Bytes have no order that a query uses.
    let _ = ore_block::<Vec<u8>>().path(segment!("blob")).encrypt(vec![1u8, 2], keyset);

    // No ordering compares a uuid.
    let id = Uuid::new(uuid::Uuid::from_u128(7));
    let _ = ciphertext().index(ore::<Uuid>()).path(segment!("id")).encrypt(id, keyset);

    // A null has no order term. A plaintext that can be null is stated
    // with `of`, and the index names the type of a present value.
    let _ = ciphertext()
        .index(ore::<Option<u32>>())
        .path(segment!("age"))
        .encrypt(Some(34u32), keyset);

    // A reference. Declare `String`: an index of `String` takes a `&str`.
    let _ = ciphertext()
        .index(ore_block::<&'static str>())
        .path(segment!("name"))
        .encrypt("Ada", keyset);

    // A query of a boolean, on an index over `u32`.
    let _ = ciphertext()
        .index(ore::<u32>())
        .path(segment!("flag"))
        .query::<op::Lt>()
        .encrypt(true, keyset);
}

fn main() {}
