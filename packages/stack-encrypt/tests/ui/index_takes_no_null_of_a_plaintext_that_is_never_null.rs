//! A null has no order term and no match terms. So an order index or the
//! match index takes a null only when the declaration states a plaintext
//! that can be null. Where nothing is stated, the index states its own
//! type, and never a null.
use stack_encrypt::encrypt::{
    ciphertext, matching, ore, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let _ = ciphertext()
        .index(ore::<u32>())
        .path(segment!("age"))
        .encrypt(None::<u32>, &keyset)
        .await;
    let _ = ciphertext()
        .index(matching())
        .path(segment!("notes"))
        .encrypt(None::<String>, &keyset)
        .await;
}

fn main() {}
