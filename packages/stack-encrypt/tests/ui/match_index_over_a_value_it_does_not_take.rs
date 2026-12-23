//! The match index tokenizes text. So it takes text: a `String`, a
//! `&str`, or a `&String`. A number, a boolean, bytes, and a nullable value
//! do not compile. A query of one does not compile either.
use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher};

fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A number has no tokens.
    let _ = ciphertext().index(matching()).path(segment!("age")).encrypt(34u32, keyset);

    // A boolean has no tokens.
    let _ = ciphertext().index(matching()).path(segment!("flag")).encrypt(true, keyset);

    // Bytes are not text.
    let _ = matching().path(segment!("blob")).encrypt(vec![1u8, 2], keyset);

    // A null has no match terms. A nullable value goes in a field of a record.
    let _ = ciphertext()
        .index(matching())
        .path(segment!("name"))
        .encrypt(Some(String::from("Ada")), keyset);

    // A query of a number.
    let _ = ciphertext()
        .index(matching())
        .path(segment!("name"))
        .query::<op::Matches>()
        .encrypt(34u32, keyset);
}

fn main() {}
