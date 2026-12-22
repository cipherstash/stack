//! Every chain of context components that a declaration allows.
//!
//! The components go in one order: one or more paths, then at most one
//! partition, then at most one bind. A ciphertext with a path can encrypt
//! and decrypt. `tests/ui/context_components_out_of_order.rs` and
//! `tests/ui/partition_or_bind_of_the_wrong_kind.rs` have the chains that the
//! compiler refuses.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptFold, DecryptionDeclaration};
use stack_encrypt::encrypt::{
    ciphertext, equality, passthrough, Declaration as _, EncryptionDeclaration,
};
use stack_encrypt::{nonempty, segment, KeysetCipher, NonEmpty, StackCipher, StackCipherText};

/// A declaration that can encrypt and decrypt.
fn runs(
    _: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()> + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>,
) {
}

/// A declaration that can encrypt.
fn encrypts(_: impl EncryptionDeclaration) {}

/// A declaration that has the decrypt step.
fn has_the_decrypt_step(_: impl DecryptFold) {}

/// An encrypted value, for a call that is only compiled.
fn labelled_value() -> StackCipherText {
    stack_encrypt::CipherText::Map(Vec::new())
}

/// The calls of a declaration with components that the caller gives.
fn given_components<K>(keyset: &KeysetCipher<'_, K>, cipher: &StackCipher<K>, encrypted: StackCipherText)
where
    K: 'static,
{
    // A given bind that is a label: the caller gives it to encrypt. To
    // decrypt, the caller gives nothing, or says what it expects.
    let labelled = ciphertext()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .bind(label(given::<UniqueId<u128>>()));
    let _ = labelled
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(9u128))
        .pending();
    let _ = labelled
        .decrypt::<String, _>(labelled_value(), cipher)
        .pending();
    let _ = labelled
        .decrypt::<String, _>(labelled_value(), cipher)
        .expect(UniqueId(9u128))
        .expect(TenantId(42u64))
        .pending();
    let _ = labelled
        .decrypt::<String, _>(labelled_value(), cipher)
        .expect((TenantId(42u64), UniqueId(9u128)))
        .pending();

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

    // The value of a given component can be text that is not empty.
    let acme = NonEmpty::new(String::from("acme")).expect("the text is not empty");
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<TenantId<NonEmpty<String>>>())
        .encrypt("ada@example.com", keyset)
        .with_partition(TenantId(acme))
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

    // Decryption takes the same components.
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
    let _ = given_components::<stack_kms::FakeDataKeySource>;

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

    // A path with every segment labelled, a labelled partition and a
    // labelled bind.
    runs(
        ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(nonempty!("acme"))))
            .bind(label(UniqueId(42u64))),
    );

    // A label on some of the three kinds and not on the others.
    runs(
        ciphertext()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .bind(label(UniqueId(42u64))),
    );

    // A value in the clear has no context to need.
    encrypts(passthrough());

    // A ciphertext with an index decrypts. The term is not opened.
    has_the_decrypt_step(ciphertext().index(equality()));
}
