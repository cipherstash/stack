//! Each encrypted field of a record stores the labels of the record. A
//! field type with no field for a label of the record does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// An email as a field of a record stores it: its labelled path, its
/// sealed value, and its equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    email: String,
}

#[derive(EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
struct EncryptedUser {
    email: Email,
}

fn main() {}
