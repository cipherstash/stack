//! `encrypt_with` and `decrypt_with` take each `given` value of their
//! declaration from the caller. The declaration can be a field reference,
//! a declaration by hand, or the declaration of a stored type. A call
//! that lacks a value does not compile. The error names the
//! value and the method that gives it.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, equality, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::stored::Declared;
use stack_encrypt::{segment, Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::{Email, EncryptedUser, User};

/// The declaration of the stored type, with no `with_partition`.
async fn of_the_stored_type(
    cipher: &StackCipher<FakeDataKeySource>,
    user: User,
) -> Result<(), Error> {
    let _user: EncryptedUser = cipher
        .default_keyset()
        .encrypt_with(<EncryptedUser as Declared<User>>::declaration(), user)
        .await?;
    Ok(())
}

/// A declaration by hand of the email alone, of a user that is bound to
/// a caller's ID. The call gives the partition, and not the bind.
async fn by_hand(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let email = record()
        .path(segment!("users"))
        .partition(label(given::<TenantId<u64>>()))
        .bind(given::<UniqueId<u64>>())
        .field_alone(
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email")),
        );
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with(email, String::from("ada@example.com"))
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

/// The declaration of the stored type, with no `expect` for the tenant.
async fn at_decryption(
    cipher: &StackCipher<FakeDataKeySource>,
    stored: EncryptedUser,
) -> Result<(), Error> {
    let _user: User = cipher
        .decrypt_with(<EncryptedUser as Declared<User>>::declaration(), stored)
        .await?;
    Ok(())
}

fn main() {}
