//! A query of `op::Between` takes its two bounds as a pair of one type.
//! A query of one value takes no pair.
use stack_encrypt::encrypt::{ciphertext, ore, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher};

fn query<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let age = ciphertext().index(ore::<u32>()).path(segment!("age"));

    // One value, where the range takes two.
    let _ = age.query::<op::Between>().encrypt(18u32, keyset);

    // Two bounds of two types.
    let _ = age.query::<op::Between>().encrypt((18u32, 65u64), keyset);

    // A pair, where the ordering takes one value.
    let _ = age.query::<op::Lt>().encrypt((18u32, 65u32), keyset);
}

fn main() {}
