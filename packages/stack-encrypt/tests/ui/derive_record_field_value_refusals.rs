//! A partition or a bind of a stored record reads a passthrough field of
//! the record. A field that the record does not have does not compile.
//! Nor does an encrypted field.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue};

/// An email as a field of a record stores it: its sealed value and its
/// equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, plaintext = u64, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Account {
    id: u64,
    email: String,
}

/// The bind reads a field that the record does not have.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(account_id)))]
struct NoField {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

/// The partition reads an encrypted field.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", partition(TenantId<u64> = field(id)))]
struct EncryptedField {
    id: Token,
    email: Token,
}

/// `field(..)` takes the name of one field.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field("id")))]
struct NotAName {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

/// The grammar of the older derive: `field = ".."`.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(field = "id"))]
struct OlderField {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

/// The grammar of the older derive: `name: Type`.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(id: u64))]
struct OlderCaller {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

/// The name of the field, with no `field(..)`.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = id))]
struct NameWithNoField {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

fn main() {}
