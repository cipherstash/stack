//! What `label(..)` refuses.
//!
//! A label is a path segment, a `TenantId`, a `UniqueId`, or a `given` one
//! of those two. A path is a label as a whole, or not at all. A label
//! does not change the kind of a value.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::{segment, StackCipher, StackCipherText};

/// What a decrypt call refuses for a label.
fn decrypt<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    // The encrypted value has the value of a label. So the caller does
    // not give it at decryption.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<u128>>()))
        .decrypt::<String, _>(encrypted, cipher)
        .with_bind(UniqueId(9u128));
}

/// What `expect` refuses.
fn expect<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    // A bind that is not a label has nothing to compare with.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(UniqueId(9u64))
        .decrypt::<String, _>(encrypted, cipher)
        .expect(UniqueId(9u64));
}

/// A partition that is expected, when only the bind is a label.
fn expect_the_other_kind<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId(42u64))
        .bind(label(UniqueId(9u64)))
        .decrypt::<String, _>(encrypted, cipher)
        .expect(TenantId(42u64));
}

/// A value of another type than the label.
fn expect_another_type<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<u128>>()))
        .decrypt::<String, _>(encrypted, cipher)
        .expect(UniqueId(9u64));
}

fn main() {
    // A value with no name.
    let _ = label(42u64);

    // A `given` value with no name.
    let _ = label(given::<u64>());

    // A labelled segment, then one that is not.
    let _ = ciphertext()
        .path(label(segment!("users")))
        .path(segment!("email"));

    // A segment that is not labelled, then one that is.
    let _ = ciphertext()
        .path(segment!("users"))
        .path(label(segment!("email")));

    // A labelled tenant ID is still not a bind.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(TenantId(42u64)));

    // A labelled unique ID is still not a partition.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(label(UniqueId(42u64)));

    // A labelled partition still needs a path before it.
    let _ = ciphertext().partition(label(TenantId(42u64)));
}
