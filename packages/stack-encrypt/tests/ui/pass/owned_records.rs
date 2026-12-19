//! The owned record forms that must compile:
//!
//! - a `struct = ..` record with passthrough, renamed, fixed-segment and
//!   nested fields;
//! - `plaintext` records over opaque and structural leaves, including a
//!   generic record and a record that stores its context;
//! - a column of records;
//! - a record whose fields are a `struct = ..` record and a `plaintext`
//!   record.
//!
//! `tests/ui/owned_record_*.rs` and `tests/ui/passthrough_misuse.rs` pin the
//! forms that must not compile.
use stack_encrypt::index::{EqualityTerm, MatchTerms, OreTerm};
use stack_encrypt::context::AeadContext;
use stack_encrypt::target::{DecryptSource, EncryptTarget};
use stack_encrypt::{
    nonempty, SealedValue, DecryptFrom, EncryptInto, Encrypted, KeysetCipher, StackCipher,
    StackCipherText,
};
use stack_kms::FakeDataKeySource;
use zeroize::Zeroize;

#[derive(Clone, Zeroize)]
struct Address {
    street: String,
}
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = Address, scope = "addresses")]
struct EncryptedAddress {
    street: SealedValue,
}

#[derive(Clone, Zeroize)]
struct User {
    id: u64,
    name: String,
    email: String,
    address: Address,
    created: i64,
}
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = User, scope = "users")]
struct EncryptedUser {
    #[stash(passthrough)]
    id: u64,
    #[stash(from = name, identity = "full_name")]
    full_name: SealedValue,
    email: SearchableEmail,
    address: EncryptedAddress,
    #[stash(passthrough, from = created)]
    created_at: i64,
    #[stash(default)]
    version: u8,
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
struct SearchableEmail {
    ciphertext: SealedValue,
    equality: EqualityTerm,
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = u32)]
struct EncryptedAge {
    c: StackCipherText,
    hm: EqualityTerm,
    ob: OreTerm<u32>,
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String, context_type = AeadContext)]
struct SealedName {
    c: StackCipherText,
}

#[derive(EncryptTarget, DecryptSource)]
struct Searchable {
    c: Encrypted<(EqualityTerm, MatchTerms)>,
}

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
struct TextEq {
    #[stash(context_field)]
    identifier: &'static str,
    c: SealedValue,
    hm: EqualityTerm,
}

/// Records as the fields of another record.
#[derive(Clone, Zeroize)]
struct Profile {
    user: User,
    age: u32,
}
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = Profile, scope = "profiles")]
struct EncryptedProfile {
    user: EncryptedUser,
    age: EncryptedAge,
}

async fn records(
    cipher: &StackCipher<FakeDataKeySource>,
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    user: User,
    profile: Profile,
) -> Result<(), stack_encrypt::Error> {
    // A struct record, alone and as a column. It takes no caller context.
    let encrypted: EncryptedUser = user.clone().encrypt_into(keyset).await?;
    let _: User = User::decrypt_from(encrypted, cipher).await?;
    let column: Vec<EncryptedUser> = vec![user.clone()].encrypt_into(keyset).await?;
    let _: Vec<User> = Vec::decrypt_from(column, cipher).await?;

    // Plaintext records require their context.
    let email: SearchableEmail = user
        .email
        .clone()
        .encrypt_into_with_context(keyset, nonempty!("users/email"))
        .await?;
    let _: String = String::decrypt_from_with_context(email, keyset, nonempty!("users/email")).await?;
    let age: EncryptedAge = 34u32.encrypt_into_with_context(keyset, nonempty!("users/age")).await?;
    let _: u32 = u32::decrypt_from_with_context(age, keyset, nonempty!("users/age")).await?;
    let name: SealedName = user
        .name
        .clone()
        .encrypt_into_with_context(keyset, nonempty!("users/name"))
        .await?;
    let _: String = String::decrypt_from_with_context(name, keyset, nonempty!("users/name")).await?;
    let text: Searchable = user
        .name
        .clone()
        .encrypt_into_with_context(keyset, nonempty!("users/name"))
        .await?;
    let _: String = String::decrypt_from_with_context(text, keyset, nonempty!("users/name")).await?;

    // A stored context. With no expected context, the record decrypts as
    // stored. With an expected context, the stored context is also checked.
    let stored: TextEq = user
        .email
        .clone()
        .encrypt_into_with_context(keyset, nonempty!("users/email"))
        .await?;
    let _: String = String::decrypt_from_with_context(stored, keyset, nonempty!("users/email")).await?;
    let stored: TextEq = user
        .email
        .encrypt_into_with_context(keyset, nonempty!("users/email"))
        .await?;
    let _: String = String::decrypt_from(stored, keyset).await?;

    // A record of records. Each inner field's context is extended by the
    // outer field's.
    let encrypted: EncryptedProfile = profile.encrypt_into(keyset).await?;
    let _: Profile = Profile::decrypt_from(encrypted, cipher).await?;
    Ok(())
}

fn main() {
    let _ = records;
}
