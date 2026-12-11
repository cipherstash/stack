//! Every chain of context parts that a declaration allows.
//!
//! The parts go in one order: one or more paths, then at most one
//! partition, then at most one bind. A ciphertext with a path can encrypt
//! and decrypt. `tests/ui/context_parts_out_of_order.rs` and
//! `tests/ui/partition_or_bind_of_the_wrong_kind.rs` have the chains that the
//! compiler refuses.
use stack_encrypt::context::{given, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptFold, DecryptionDeclaration};
use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _, EncryptionDeclaration};
use stack_encrypt::{nonempty, segment, KeysetCipher, StackCipher, StackCipherText};

/// A declaration that can encrypt and decrypt.
fn runs(
    _: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + DecryptionDeclaration,
) {
}

/// A declaration that can encrypt.
fn encrypts(_: impl EncryptionDeclaration) {}

/// A declaration that has the decrypt step.
fn has_the_decrypt_step(_: impl DecryptFold) {}

/// The calls of a declaration with parts that the caller gives.
fn given_parts<K>(keyset: &KeysetCipher<'_, K>, cipher: &StackCipher<K>, encrypted: StackCipherText)
where
    K: 'static,
{
    // A given partition takes a tenant ID.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(42u64))
        .pending();

    // A given bind takes a unique ID.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(given::<UniqueId<u128>>())
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(9u128))
        .pending();

    // The value of a given part can be text.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<String>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(String::from("acme")))
        .pending();

    // A partition of the declaration takes no value, and the bind is given.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(TenantId(nonempty!("acme")))
        .bind(given::<UniqueId<u128>>())
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(9u128))
        .pending();

    // The partition and the bind are given in either order.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(9u128))
        .with_partition(TenantId(42u64))
        .pending();

    // Decryption takes the same parts.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .decrypt::<String, _>(encrypted, cipher)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(9u128))
        .pending();
}

fn main() {
    // The function is checked by the compiler. It is not run.
    let _ = given_parts::<stack_kms::FakeDataKeySource>;

    // One path, or several.
    runs(ciphertext().path(segment!("users")));
    runs(ciphertext().path(segment!("users")).path(segment!("email")));

    // A partition after the paths.
    runs(
        ciphertext()
            .path(segment!("users"))
            .partition(TenantId(nonempty!("acme"))),
    );
    runs(
        ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(42u64)),
    );

    // A bind after the paths.
    runs(ciphertext().path(segment!("users")).bind(UniqueId(42u64)));
    runs(
        ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .bind(UniqueId(nonempty!("record-7"))),
    );

    // All three kinds, in order.
    runs(
        ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(nonempty!("acme")))
            .bind(UniqueId(42u64)),
    );

    // A value in the clear has no context to need.
    encrypts(passthrough());

    // The first side of a `zip` decrypts.
    has_the_decrypt_step(ciphertext().zip(passthrough()));
}
