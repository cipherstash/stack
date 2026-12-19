//! Each shape of value that a declaration encrypts, and each type that it
//! decrypts into.
//!
//! `tests/ui/wrong_shape_to_encrypt.rs` and
//! `tests/ui/wrong_shape_to_decrypt.rs` have the calls that the compiler
//! refuses.
use std::collections::BTreeMap;

use recipher_aead::plaintext::AnySink;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::DynamicDeclaration;
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{
    segment, Decrypt, Encrypt, EncryptNull, KeysetCipher, Protected, StackCipher, StackCipherText,
};
use vitaminc_protected::AsProtectedRef;
use zeroize::Zeroize;

#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    id: u64,
}

/// A value whose shape is known only when the code runs. It has `Encrypt`
/// and no trait of a shape.
struct OfAnyShape;

impl Encrypt for OfAnyShape {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        7u64.visit(sink)
    }
}

impl EncryptNull for OfAnyShape {}

fn user() -> User {
    User {
        email: String::from("ada@example.com"),
        id: 7,
    }
}

/// What each declaration encrypts.
fn encrypts<K>(data: DynamicDeclaration, keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let email = || ciphertext().path(segment!("users")).path(segment!("email"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    };

    // A ciphertext: one scalar, by value or by reference, or an `Option`
    // of one.
    let text = String::from("ada@example.com");
    let _ = email().encrypt("ada@example.com", keyset);
    let _ = email().encrypt(&text, keyset);
    let _ = email().encrypt(text, keyset);
    let _ = email().encrypt(7u64, keyset);
    let _ = email().encrypt(Some(7u64), keyset);
    let _ = email().encrypt(None::<&str>, keyset);
    let maybe = Some(String::from("ada@example.com"));
    let _ = email().encrypt(&maybe, keyset);

    // A protected value has the shape of the value inside it. A ciphertext
    // takes a protected scalar or `Option` of one: by value, by reference,
    // and as a `ProtectedRef`.
    let _ = email().encrypt(Protected::new(7u64), keyset);
    let _ = email().encrypt(Protected::new(Some(7u64)), keyset);
    let protected = Protected::new(Some(String::from("ada@example.com")));
    let _ = email().encrypt(&protected, keyset);
    let _ = email().encrypt(protected.as_protected_ref(), keyset);
    let _ = email().encrypt(&protected.as_protected_ref(), keyset);

    // A record: a struct with named fields, by value or by reference, or
    // a map.
    let ada = user();
    let _ = users().encrypt(&ada, keyset);
    let _ = users().encrypt(ada, keyset);
    let _ = users().encrypt(BTreeMap::<&str, &str>::new(), keyset);

    // A record takes a protected struct: by value, by reference, and as a
    // `ProtectedRef`.
    let _ = users().encrypt(Protected::new(user()), keyset);
    let protected = Protected::new(user());
    let _ = users().encrypt(&protected, keyset);
    let _ = users().encrypt(protected.as_protected_ref(), keyset);
    let _ = users().encrypt(&protected.as_protected_ref(), keyset);

    // A passthrough: a value of any shape.
    let _ = passthrough().encrypt(7u64, keyset);
    let _ = passthrough().encrypt(user(), keyset);
    let _ = passthrough().encrypt(vec![1u64, 2], keyset);
    let _ = passthrough().encrypt(None::<User>, keyset);
    let _ = passthrough().encrypt(OfAnyShape, keyset);

    // A declaration that is data: a value of any shape. A ciphertext in the
    // data refuses a value that is not a scalar or a null, when the code
    // runs.
    let _ = data.clone().encrypt(7u64, keyset);
    let _ = data.clone().encrypt(user(), keyset);
    let _ = data.encrypt(OfAnyShape, keyset);
}

/// What each declaration decrypts into.
fn decrypts<K>(
    data: DynamicDeclaration,
    encrypted: impl Fn() -> StackCipherText,
    cipher: &StackCipher<K>,
) {
    let email = || ciphertext().path(segment!("users")).path(segment!("email"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    };

    // A ciphertext: a type that is built from one scalar, or an `Option`
    // of one.
    let _ = email().decrypt::<String, _>(encrypted(), cipher);
    let _ = email().decrypt::<u64, _>(encrypted(), cipher);
    let _ = email().decrypt::<Option<String>, _>(encrypted(), cipher);

    // A record: a type that is built from a map.
    let _ = users().decrypt::<User, _>(encrypted(), cipher);

    // A passthrough: any type.
    let _ = passthrough().decrypt::<u64, _>(encrypted(), cipher);
    let _ = passthrough().decrypt::<User, _>(encrypted(), cipher);
    let _ = passthrough().decrypt::<Vec<u64>, _>(encrypted(), cipher);
    let _ = passthrough().decrypt::<Option<User>, _>(encrypted(), cipher);

    // A declaration that is data: any type.
    let _ = data.clone().decrypt::<u64, _>(encrypted(), cipher);
    let _ = data.decrypt::<User, _>(encrypted(), cipher);
}

fn main() {}
