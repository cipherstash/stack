//! A declaration encrypts a value of the shape that it takes, and no
//! other. `tests/ui/pass/shapes.rs` has the calls that compile.

use recipher_aead::plaintext::AnySink;
use stack_encrypt::encrypt::{
    ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::{segment, Encrypt, EncryptNull, KeysetCipher, Seq};

#[derive(Encrypt)]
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

fn calls<K>(keyset: &KeysetCipher<'_, K>)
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

    // A ciphertext does not encrypt a struct.
    let _ = email().encrypt(user(), keyset);

    // A ciphertext does not encrypt a sequence.
    let _ = email().encrypt(vec![1u64, 2], keyset);

    // A ciphertext does not encrypt a value whose shape is known only when
    // the code runs.
    let _ = email().encrypt(OfAnyShape, keyset);

    // A record does not encrypt a scalar.
    let _ = users().encrypt("ada@example.com", keyset);

    // A record does not encrypt an `Option` of a struct: a `None` is not a
    // map.
    let _ = users().encrypt(Some(user()), keyset);

    // A ciphertext does not encrypt an iterator in a `Seq`: a `Seq` is a
    // sequence.
    let _ = email().encrypt(Seq(["ada@example.com"].into_iter()), keyset);

    // A record does not encrypt an iterator in a `Seq`.
    let _ = users().encrypt(Seq([user()].into_iter()), keyset);
}

fn main() {}
