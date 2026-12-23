//! An order index is declared over the type of its value. The term of a
//! value depends on its type, and the terms of two types do not compare.
//! So a value or a query of another type does not compile.
use stack_encrypt::encrypt::{
    ciphertext, ore, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::{op, segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let age = ciphertext().index(ore::<u32>()).path(segment!("age"));

    // A query of another width.
    let _ = age.query::<op::Lt>().encrypt(65i64, keyset);

    // A stored value of another width.
    let _ = age.encrypt(34u16, keyset);

    // Text where the index is over a number.
    let n = ciphertext().index(ore_block::<u32>()).path(segment!("n"));
    let _ = n.query::<op::Gt>().encrypt("7", keyset);
}

fn main() {}
