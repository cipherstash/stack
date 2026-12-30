//! `encrypt_with` takes a declaration that can encrypt, as `encrypt` does.
//! A ciphertext with no path has no context, so it does not compile.
use stack_encrypt::encrypt::ciphertext;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Error, SealedValue, StackCipher};

/// A note with no path.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Note {
    sealed: SealedValue,
}

async fn case(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _note: Note = cipher
        .default_keyset()
        .encrypt_with(ciphertext().of::<String>(), String::from("call Ada"))
        .await?;
    Ok(())
}

fn main() {}
