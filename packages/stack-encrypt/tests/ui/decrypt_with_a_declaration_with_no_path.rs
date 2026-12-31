//! `decrypt_with` takes a declaration that can decrypt, as `decrypt` does.
//! A ciphertext with no path has no context, so it does not compile, on
//! the cipher and on a keyset.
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

async fn on_the_cipher(cipher: &StackCipher<FakeDataKeySource>, note: Note) -> Result<(), Error> {
    let _text: String = cipher
        .decrypt_with(ciphertext().of::<String>(), note)
        .await?;
    Ok(())
}

async fn on_a_keyset(cipher: &StackCipher<FakeDataKeySource>, note: Note) -> Result<(), Error> {
    let _text: String = cipher
        .default_keyset()
        .decrypt_with(ciphertext().of::<String>(), note)
        .await?;
    Ok(())
}

fn main() {}
