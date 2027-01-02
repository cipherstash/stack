//! A nickname can be null, so the query of the field takes an `Option`.
//! The query struct states `String` alone. So a query of an `Option` into
//! it does not compile, though the query of the field takes one. A
//! `&str` compiles: it takes the impl for a `String`.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::{EncryptTarget, QueryTarget};
use stack_encrypt::{op, Decrypt, Encrypt, Error, SealedValue, StackCipher};
use zeroize::Zeroize;

#[derive(Encrypt, Decrypt, Zeroize)]
pub struct Person {
    id: u64,
    nickname: Option<String>,
}

#[derive(EncryptTarget)]
#[stash(plaintext = Option<String>, error = TranscodeError)]
pub struct Nickname {
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
}

#[derive(EncryptTarget)]
#[stash(record = Person, path = "people")]
pub struct EncryptedPerson {
    #[stash(passthrough)]
    id: u64,
    nickname: Nickname,
}

#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Nickname))]
pub struct NicknameQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}

async fn query(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let keyset = cipher.default_keyset();
    let _text = keyset
        .encrypt_with(EncryptedPerson::NICKNAME.query::<op::Eq>(), "Countess")
        .await?;
    let _option = keyset
        .encrypt_with(EncryptedPerson::NICKNAME.query::<op::Eq>(), Some("Countess"))
        .await?;
    Ok(())
}

fn main() {}
