//! The values that a query of each index takes, on a ciphertext that
//! states its plaintext. Each takes a value of the stated type, or a
//! borrow of one. A plaintext that can be null takes an `Option` too, on
//! the equality index only.
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ore, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::{op, segment, KeysetCipher};

fn equality_of_text<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let email = ciphertext()
        .of::<String>()
        .index(equality())
        .path(segment!("email"));
    let text = String::from("ada@example.com");
    let _ = email.query::<op::Eq>().encrypt("ada@example.com", keyset);
    let _ = email.query::<op::Eq>().encrypt(&text, keyset);
    let _ = email.query::<op::Eq>().encrypt(text, keyset);
}

fn equality_of_text_that_can_be_null<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let nickname = ciphertext()
        .of::<Option<String>>()
        .index(equality())
        .path(segment!("nickname"));
    let _ = nickname.query::<op::Eq>().encrypt("Ada", keyset);
    let _ = nickname.query::<op::Eq>().encrypt(Some("Ada"), keyset);
    let _ = nickname.query::<op::Eq>().encrypt(None::<String>, keyset);
}

fn equality_of_bytes<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let key = ciphertext()
        .of::<Vec<u8>>()
        .index(equality())
        .path(segment!("key"));
    let _ = key.query::<op::Eq>().encrypt(&[1u8, 2][..], keyset);
    let _ = key.query::<op::Eq>().encrypt(vec![1u8, 2], keyset);
}

fn equality_of_a_number<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let age = ciphertext()
        .of::<u32>()
        .index(equality())
        .path(segment!("age"));
    // A literal with no suffix takes the stated type.
    let _ = age.query::<op::Eq>().encrypt(18, keyset);
}

fn order_of_a_number_that_can_be_null<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let age = ciphertext()
        .of::<Option<u32>>()
        .index(ore::<u32>())
        .path(segment!("age"));
    let _ = age.query::<op::Lt>().encrypt(18, keyset);
    let _ = age.query::<op::Lt>().encrypt(&18u32, keyset);
    let _ = age.query::<op::Between>().encrypt((18, 65), keyset);
}

fn match_of_text_that_can_be_null<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let bio = ciphertext()
        .of::<Option<String>>()
        .index(matching())
        .path(segment!("bio"));
    let _ = bio.query::<op::Matches>().encrypt("engine", keyset);
}

fn main() {}
