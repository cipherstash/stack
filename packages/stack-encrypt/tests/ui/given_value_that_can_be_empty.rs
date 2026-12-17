//! A value that the caller gives is never empty, by its type.
//!
//! The type of a `given` partition or bind is an integer, or a `NonEmpty`
//! value. A type that can be empty does not compile where the declaration
//! takes it, plain or labelled. A value of another type does not compile
//! where the caller gives it, on encrypt, on decrypt, or in `expect`.
//! `tests/ui/pass/context_components.rs` has the given values that compile.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{segment, KeysetCipher, NonEmpty, StackCipher, StackCipherText};

/// The calls of a declaration whose given values are of the wrong type.
fn calls<K>(
    keyset: &KeysetCipher<'_, K>,
    cipher: &StackCipher<K>,
    encrypted: StackCipherText,
    expected: StackCipherText,
) where
    K: 'static,
{
    let tenants = || {
        ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<NonEmpty<String>>>())
    };
    let labelled_tenants = || {
        ciphertext()
            .path(segment!("users"))
            .partition(label(given::<TenantId<NonEmpty<String>>>()))
    };

    // Text that can be empty, given to encrypt.
    let _ = tenants()
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(String::from("acme")));

    // Text that can be empty, given to decrypt.
    let _ = tenants()
        .decrypt::<String, _>(encrypted, cipher)
        .with_partition(TenantId(String::from("acme")));

    // Text that can be empty, in what the caller expects of a label.
    let _ = labelled_tenants()
        .decrypt::<String, _>(expected, cipher)
        .expect(TenantId(String::from("acme")));
}

fn main() {
    // A partition that can be empty.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<String>>());

    // A bind that can be empty.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(given::<UniqueId<Vec<u8>>>());

    // A labelled partition and a labelled bind that can be empty.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(label(given::<TenantId<&'static str>>()));
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<String>>()));
}
