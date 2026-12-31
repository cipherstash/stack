//! A field alone has no field to read a value from. So the caller gives
//! each value that its record reads from a field, as for a `given` value.
//! A call that lacks it does not compile.
use stack_encrypt::context::{from_field, label, TenantId, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, equality, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, Error, SealedValue, StackCipher};

/// An email with no path and no label: its sealed value and its term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    sealed: SealedValue,
    hm: EqualityTerm,
}

/// An email with no path: its sealed value, the tenant as a label, and its
/// term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct LabelledEmail {
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// The email of an account alone. The account reads its bind from the
/// field `id`. The call gives no bind.
async fn without_the_bind(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let email = record()
        .path(segment!("accounts"))
        .bind(from_field::<UniqueId<u64>>("id"))
        .field_alone(
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email")),
        );
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with(email, String::from("ada@example.com"))
        .await?;
    Ok(())
}

/// The email of a member alone. The member reads a labelled partition from
/// the field `tenant`. The call gives no partition.
async fn without_the_partition(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let email = record()
        .path(segment!("members"))
        .partition(label(from_field::<TenantId<u64>>("tenant")))
        .field_alone(
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email")),
        );
    let _email: LabelledEmail = cipher
        .default_keyset()
        .encrypt_with(email, String::from("ada@example.com"))
        .await?;
    Ok(())
}

fn main() {}
