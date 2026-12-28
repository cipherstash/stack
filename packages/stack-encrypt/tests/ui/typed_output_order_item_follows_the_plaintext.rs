//! The item of an order index in a typed output follows the stated
//! plaintext. Under a plaintext that can be null, the item is an `Option`
//! of the term, because a null has no order term. Under a plaintext that
//! is never null, the item is the term. A caller names the item that the
//! declaration gives.
use stack_encrypt::encrypt::{ciphertext, ore, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::OreTerm;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, StackCipher};

async fn seal(cipher: &StackCipher<FakeDataKeySource>) {
    let keyset = cipher.default_keyset();
    let _: Encrypted<Option<u32>, HList![OreTerm<u32>], HNil> = ciphertext()
        .of::<Option<u32>>()
        .index(ore::<u32>())
        .path(segment!("age"))
        .encrypt(Some(7u32), &keyset)
        .typed()
        .await
        .unwrap();
    let _: Encrypted<u32, HList![Option<OreTerm<u32>>], HNil> = ciphertext()
        .of::<u32>()
        .index(ore::<u32>())
        .path(segment!("age"))
        .encrypt(7u32, &keyset)
        .typed()
        .await
        .unwrap();
}

fn main() {}
