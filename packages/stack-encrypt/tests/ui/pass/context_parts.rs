//! Every chain of context parts that a declaration allows.
//!
//! The parts go in one order: the paths, then the partitions, then the
//! binds. A ciphertext with one part of any kind can encrypt and decrypt.
//! `tests/ui/context_parts_out_of_order.rs` has the chains that the
//! compiler refuses.
use stack_encrypt::context::given;
use stack_encrypt::decrypt::{DecryptFold, DecryptionDeclaration};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, BindDeclaration as _, Declaration as _, EncryptionDeclaration,
    PartitionDeclaration as _, PathDeclaration as _,
};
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
    // One given partition takes one value.
    let _ = ciphertext()
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition(42u64)
        .pending();

    // Several take a tuple, in the order of the declaration.
    let _ = ciphertext()
        .partition(given::<&str>())
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition(("eu", 42u64))
        .pending();
    let _ = ciphertext()
        .bind(given::<u8>())
        .bind(given::<u16>())
        .bind(given::<u32>())
        .bind(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_bind((1u8, 2u16, 3u32, 4u64))
        .pending();

    // A part of the declaration between two given parts takes no value.
    let _ = ciphertext()
        .partition(given::<&str>())
        .partition(nonempty!("fixed"))
        .partition(given::<u64>())
        .encrypt("ada@example.com", keyset)
        .with_partition(("eu", 42u64))
        .pending();

    // Four given parts of one kind is the most. A part of the declaration
    // is not counted.
    let _ = ciphertext()
        .partition(given::<u8>())
        .partition(given::<u16>())
        .partition(nonempty!("fixed"))
        .partition(given::<u32>())
        .partition(given::<u64>())
        .partition(7u64)
        .bind(given::<u8>())
        .bind(given::<u16>())
        .bind(given::<u32>())
        .bind(given::<u64>())
        .bind(7u64)
        .encrypt("ada@example.com", keyset)
        .with_partition((1u8, 2u16, 3u32, 4u64))
        .with_bind((1u8, 2u16, 3u32, 4u64))
        .pending();

    // The partitions and the binds are given in either order.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<u64>())
        .bind(given::<u128>())
        .encrypt("ada@example.com", keyset)
        .with_bind(9u128)
        .with_partition(42u64)
        .pending();

    // Decryption takes the same values.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(given::<u64>())
        .bind(given::<u128>())
        .decrypt::<String, _>(encrypted, cipher)
        .with_partition(42u64)
        .with_bind(9u128)
        .pending();
}

fn main() {
    // The function is checked by the compiler. It is not run.
    let _ = given_parts::<stack_kms::FakeDataKeySource>;

    // One part of each kind.
    runs(ciphertext().path(segment!("users")));
    runs(ciphertext().partition(nonempty!("tenant-a")));
    runs(ciphertext().bind(42u64));

    // Several parts of one kind.
    runs(ciphertext().path(segment!("users")).path(segment!("email")));
    runs(ciphertext().partition(nonempty!("eu")).partition(7u64));
    runs(ciphertext().bind(nonempty!("record-7")).bind(2u8));

    // Two kinds, in order.
    runs(
        ciphertext()
            .path(segment!("users"))
            .partition(nonempty!("tenant-a")),
    );
    runs(ciphertext().path(segment!("users")).bind(42u64));
    runs(ciphertext().partition(nonempty!("tenant-a")).bind(42u64));

    // All three kinds, in order.
    runs(
        ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(nonempty!("eu"))
            .partition(7u64)
            .bind(nonempty!("record-7"))
            .bind(2u8),
    );

    // A value in the clear has no context to need.
    encrypts(passthrough());

    // The first side of a `zip` decrypts.
    has_the_decrypt_step(ciphertext().zip(passthrough()));
}
