//! The refusals of a stored struct. Each one names the field or the key,
//! and says what to do.
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

type StoredError = ();

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct CiphertextKey {
    #[stash(ciphertext)]
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String)]
struct PathKeyWithNoError {
    sealed: SealedValue,
    #[stash(path)]
    path: Path,
}

#[derive(EncryptTarget)]
#[stash(error = StoredError)]
struct NoPlaintext {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError, context_type = AeadContext)]
struct OlderStructKey {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct OlderFieldKey {
    sealed: SealedValue,
    #[stash(passthrough)]
    tenant: u64,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Generic<SEALED> {
    sealed: SEALED,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(crate = "::stack_encrypt", crate = "::stack_encrypt")]
struct CrateTwice {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError, error = StoredError)]
struct ErrorTwice {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = &'static str, error = StoredError)]
struct BorrowedPlaintext {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, plaintext = String, error = StoredError)]
struct PlaintextTwice {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct DefaultTwice {
    sealed: SealedValue,
    #[stash(default, default)]
    version: u8,
}

fn main() {}
