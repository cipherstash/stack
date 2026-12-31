//! The `let` names the stored type of `encrypt_with`. With no type there,
//! the call does not compile. After `.await?`, the compiler takes the
//! unnamed type to be `()`, and says that `()` is not built from the
//! output.
use stack_encrypt::context::TenantId;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::EncryptedUser;

fn call(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let _call = keyset
        .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
        .with_partition(TenantId(42u64));
}

async fn awaited(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _email = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
        .with_partition(TenantId(42u64))
        .await?;
    Ok(())
}

fn main() {}
