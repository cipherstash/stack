//! `encrypt_with` takes a declaration with a typed output. A ciphertext
//! with no `of::<T>()` has none.
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, Error, StackCipher};

#[path = "support/users.rs"]
mod users;
use users::Email;

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _email: Email = cipher
        .default_keyset()
        .encrypt_with(
            ciphertext().path(segment!("emails")),
            String::from("ada@example.com"),
        )
        .await?;
    Ok(())
}

fn main() {}
