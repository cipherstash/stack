//! The stored record of the `field_alone_*` cases. It is a user of a
//! tenant that the caller gives. It has an email, an age, and an ID in the
//! clear. Each case includes this file with `#[path]`.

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
pub struct Email {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// An age as a field of a record stores it: its labelled path and its
/// sealed value. It has no order index.
#[derive(EncryptTarget)]
#[stash(plaintext = u32, error = TranscodeError)]
pub struct Age {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

/// The plaintext of one user.
#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
pub struct User {
    pub id: u64,
    pub email: String,
    pub age: u32,
}

/// One user as a stored record of `users`, of a tenant that the caller
/// gives.
#[derive(EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
pub struct EncryptedUser {
    #[stash(passthrough)]
    pub id: u64,
    pub email: Email,
    pub age: Age,
}
