//! Every chain of context parts that a declaration allows.
//!
//! The parts go in one order: the paths, then the partitions, then the
//! binds. A ciphertext with one part of any kind can encrypt and decrypt.
//! `tests/ui/context_parts_out_of_order.rs` has the chains that the
//! compiler refuses.
use stack_encrypt::decrypt::{DecryptionDeclaration, DecryptFold};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, BindDeclaration as _, Declaration as _, EncryptionDeclaration,
    PartitionDeclaration as _, PathDeclaration as _,
};
use stack_encrypt::{nonempty, segment};

/// A declaration that can encrypt and decrypt.
fn runs(_: impl EncryptionDeclaration + DecryptionDeclaration) {}

/// A declaration that can encrypt.
fn encrypts(_: impl EncryptionDeclaration) {}

/// A declaration that has the decrypt step.
fn has_the_decrypt_step(_: impl DecryptFold) {}

fn main() {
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
