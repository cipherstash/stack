//! A stored record reads its bind from a field of the plaintext. So the
//! caller gives no bind: `.with_bind(..)` does not compile on either call.
//! Nor does `.expect(..)` of the bind at decryption. A partition read from
//! a field is a tenant that the call expects: a call with no `.expect(..)`
//! does not compile.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, Error, SealedValue, StackCipher};

/// An email as a field of a record stores it: its sealed value and its
/// equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hm: EqualityTerm,
}

/// A note as a field of a record stores it: its sealed value, the tenant
/// of its record, and its equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Body {
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Account {
    id: u64,
    email: String,
}

/// An account, bound to its id.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct Note {
    tenant: u64,
    body: String,
}

/// A note, in the partition of its own tenant. The partition is a label.
#[derive(EncryptTarget)]
#[stash(record = Note, path = "notes", partition(label, TenantId<u64> = field(tenant)))]
struct EncryptedNote {
    #[stash(passthrough)]
    tenant: u64,
    body: Body,
}

async fn given_at_encryption(
    cipher: &StackCipher<FakeDataKeySource>,
    account: Account,
) -> Result<(), Error> {
    let _record: EncryptedAccount = cipher
        .default_keyset()
        .encrypt_stored(account)
        .with_bind(UniqueId(7u64))
        .await?;
    Ok(())
}

async fn given_at_decryption(
    cipher: &StackCipher<FakeDataKeySource>,
    record: EncryptedAccount,
) -> Result<(), Error> {
    let _account: Account = cipher
        .decrypt_stored(record)
        .with_bind(UniqueId(7u64))
        .await?;
    Ok(())
}

async fn expected_at_decryption(
    cipher: &StackCipher<FakeDataKeySource>,
    record: EncryptedAccount,
) -> Result<(), Error> {
    let _account: Account = cipher.decrypt_stored(record).expect(UniqueId(7u64)).await?;
    Ok(())
}

async fn partition_not_expected(
    cipher: &StackCipher<FakeDataKeySource>,
    record: EncryptedNote,
) -> Result<(), Error> {
    let _note: Note = cipher.decrypt_stored(record).await?;
    Ok(())
}

fn main() {}
