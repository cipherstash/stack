//! A declaration decrypts into a type that is built from the shape that
//! it holds, and into no other. `tests/ui/pass/shapes.rs` has the calls
//! that compile.

use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::{segment, Decrypt, StackCipher, StackCipherText};
use zeroize::Zeroize;

#[derive(Decrypt, Zeroize)]
struct User {
    email: String,
    id: u64,
}

fn calls<K>(encrypted: impl Fn() -> StackCipherText, cipher: &StackCipher<K>) {
    let email = || ciphertext().path(segment!("users")).path(segment!("email"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    };

    // A ciphertext does not decrypt into a struct.
    let _ = email().decrypt::<User, _>(encrypted(), cipher);

    // A ciphertext does not decrypt into an `Option` of a struct.
    let _ = email().decrypt::<Option<User>, _>(encrypted(), cipher);

    // A ciphertext does not decrypt into a sequence.
    let _ = email().decrypt::<Vec<u64>, _>(encrypted(), cipher);

    // A record does not decrypt into text.
    let _ = users().decrypt::<String, _>(encrypted(), cipher);
}

fn main() {}
