//! The kind of a partition or a bind is built from the value of the field
//! that it reads. A field of another type does not compile, nor does a
//! field that may be null: a `None` has no ID.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// An email as a field of a record stores it: its sealed value and its
/// equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Account {
    id: u32,
    email: String,
}

/// The bind is a `UniqueId<u64>`, and the field `id` is a `u32`.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u32,
    email: Token,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Note {
    tenant: Option<u64>,
    body: String,
}

/// The partition is a `TenantId<u64>`, and the field `tenant` may be null.
#[derive(EncryptTarget)]
#[stash(record = Note, path = "notes", partition(TenantId<u64> = field(tenant)))]
struct EncryptedNote {
    #[stash(passthrough)]
    tenant: Option<u64>,
    body: Token,
}

fn main() {}
