//! The calls that the compiler refuses for a path from the caller.
//!
//! A call gives one text for each segment that the declaration takes from
//! the caller. A call that lacks the path cannot run. A declaration with no
//! segment from the caller takes no path at the call. A call takes one
//! expected path.
//! `tests/ui/pass/given_paths.rs` has the calls that compile.
use stack_encrypt::context::{given, label, PathSegment};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher, StackCipher, StackCipherText};

async fn encrypt<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    // The path is forgotten.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .await;

    // The path of a query is forgotten.
    let _ = ciphertext()
        .index(equality())
        .path(label(given::<PathSegment>()))
        .query::<op::Eq>()
        .encrypt("ada@example.com", keyset)
        .await;

    // One segment for a declaration that takes two.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .with_path("users");

    // Three segments for a declaration that takes two.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .with_path(("users", "email", "old"));

    // A segment that is not text.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .with_path(42u64);

    // The declaration takes no segment from the caller.
    let _ = ciphertext()
        .path(segment!("users"))
        .encrypt("ada@example.com", keyset)
        .with_path("email");
}

fn decrypt<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    // The declaration takes no segment from the caller.
    let _ = ciphertext()
        .path(label(segment!("users")))
        .decrypt::<String, _>(encrypted, cipher)
        .expect_path("users");
}

fn expect_one_segment_for_two<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .decrypt::<String, _>(encrypted, cipher)
        .expect_path("users");
}

fn expect_the_path_twice<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    // A call takes one expected path.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .decrypt::<String, _>(encrypted, cipher)
        .expect_path("users")
        .expect_path("customers");
}

fn main() {}
