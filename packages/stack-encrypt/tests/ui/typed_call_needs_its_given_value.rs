//! A typed call waits for the value of each `given` component. A call that
//! lacks one cannot be awaited.
use stack_encrypt::context::{given, label, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let _ = ciphertext()
        .of::<u64>()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<u64>>()))
        .encrypt(7u64, &keyset)
        .typed()
        .await;
}

fn main() {}
