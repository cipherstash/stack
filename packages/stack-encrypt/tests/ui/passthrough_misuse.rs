//! `passthrough` moves a field of the plaintext struct into the record, in
//! the clear. The attribute is refused on a `plaintext` record, and beside
//! the attributes of a derived field.
use stack_encrypt::target::{DecryptSource, EncryptTarget};
use stack_encrypt::SealedValue;

#[derive(zeroize::Zeroize)]
struct User {
    id: u64,
    email: String,
}

/// A `plaintext` record derives every field from the whole value, so it has no
/// field to pass through.
#[derive(EncryptTarget)]
#[stash(plaintext = String)]
struct WholeValue {
    #[stash(passthrough)]
    id: u64,
    email: SealedValue,
}

/// A passthrough field is moved as it is, so it cannot also be derived.
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = User, scope = "users")]
struct Marked {
    #[stash(passthrough, decrypt)]
    id: u64,
    email: SealedValue,
}

/// One plaintext field has one output.
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = User, scope = "users")]
struct Twice {
    #[stash(passthrough, from = email)]
    plain_email: String,
    email: SealedValue,
}

fn main() {}
