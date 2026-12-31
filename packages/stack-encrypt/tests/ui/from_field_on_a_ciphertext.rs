//! A value read from a field is for the partition or the bind of a record.
//! A ciphertext alone has no fields, so neither direction compiles. Nor
//! does the declaration inside `sequence().each(..)`, when it is not a
//! record.
use stack_encrypt::context::{from_field, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::{Encrypted, HNil};
use stack_encrypt::{segment, Error, StackCipher};

async fn encryption(cipher: &StackCipher<FakeDataKeySource>) -> Result<(), Error> {
    let _output = ciphertext()
        .of::<String>()
        .path(segment!("notes"))
        .bind(from_field::<UniqueId<u64>>("id"))
        .encrypt("a note".to_owned(), &cipher.default_keyset())
        .typed()
        .await?;
    Ok(())
}

async fn decryption(
    cipher: &StackCipher<FakeDataKeySource>,
    output: Encrypted<String, HNil>,
) -> Result<(), Error> {
    let _note: String = ciphertext()
        .of::<String>()
        .path(segment!("notes"))
        .partition(from_field::<TenantId<u64>>("tenant"))
        .decrypt_typed(output, cipher)
        .await?;
    Ok(())
}

fn in_a_sequence() {
    let _notes = sequence().each(
        ciphertext()
            .of::<String>()
            .path(segment!("notes"))
            .bind(from_field::<UniqueId<u64>>("id")),
    );
}

/// A record inside `each(..)` reads its own fields: this one compiles.
fn records_in_a_sequence() {
    let _accounts = sequence().each(
        record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u64>>("id"))
            .field("id", passthrough().of::<u64>())
            .field("email", ciphertext().of::<String>().path(segment!("email"))),
    );
}

fn main() {}
