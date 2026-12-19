//! The context that a path gives a call, read before any key is requested.
//!
//! [`Pending::context`](stack_encrypt::Pending::context) shows the contexts
//! that a call will use. So these tests check what the `path` adapter adds,
//! for an encrypt call and for a decrypt call, without a key request:
//!
//! | Declaration | Context |
//! |---|---|
//! | `.path(a)` | `a` |
//! | `.path(a).path(b)` | `(a, b)` |
//! | `.path(a).path(b).path(c)` | `((a, b), c)` |
//!
//! A ciphertext has one context. The query context and the stored context
//! that the view shows are the same.
#![cfg(feature = "testing")]

use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{assert_context, segment, CallContexts, StackCipher, StackCipherText};

/// The value that every test encrypts.
const EMAIL: &str = "ada@example.com";

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

/// The contexts of the two calls of one declaration.
struct Calls {
    encrypt: CallContexts,
    decrypt: CallContexts,
}

/// The contexts of an encrypt call and of a decrypt call. `declaration`
/// builds the same declaration each time it is called.
async fn calls<D>(declaration: impl Fn() -> D) -> Calls
where
    D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<&'static str, Encrypted = StackCipherText>
        + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
        + Decrypts<String>,
{
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let encrypt = declaration().encrypt(EMAIL, &keyset).pending().context();
    let encrypted: StackCipherText = declaration()
        .encrypt(EMAIL, &keyset)
        .await
        .expect("the declaration encrypts the value");
    let decrypt = declaration()
        .decrypt::<String, _>(encrypted, &cipher)
        .pending()
        .context();
    Calls { encrypt, decrypt }
}

mod given_one_path {
    use super::*;

    async fn scenario() -> Calls {
        calls(|| ciphertext().path(segment!("users"))).await
    }

    #[tokio::test]
    async fn encrypts_under_that_path() {
        assert_context!(scenario().await.encrypt, ["users"]);
    }

    #[tokio::test]
    async fn decrypts_under_that_path() {
        assert_context!(scenario().await.decrypt, ["users"]);
    }
}

mod given_two_paths {
    use super::*;

    async fn scenario() -> Calls {
        calls(|| ciphertext().path(segment!("users")).path(segment!("email"))).await
    }

    #[tokio::test]
    async fn encrypts_under_the_first_path_then_the_second() {
        assert_context!(scenario().await.encrypt, ["users", "email"]);
    }

    #[tokio::test]
    async fn decrypts_under_the_first_path_then_the_second() {
        assert_context!(scenario().await.decrypt, ["users", "email"]);
    }

    #[tokio::test]
    async fn decrypts_under_the_context_that_it_encrypts_under() {
        let calls = scenario().await;

        assert_eq!(
            calls.decrypt, calls.encrypt,
            "the two calls of one declaration should have the same contexts"
        );
    }
}

mod given_three_paths {
    use super::*;

    async fn scenario() -> Calls {
        calls(|| {
            ciphertext()
                .path(segment!("teams"))
                .path(segment!("users"))
                .path(segment!("email"))
        })
        .await
    }

    #[tokio::test]
    async fn encrypts_under_each_later_path_nested_after_the_earlier_ones() {
        assert_context!(scenario().await.encrypt, [["teams", "users"], "email"]);
    }

    #[tokio::test]
    async fn decrypts_under_each_later_path_nested_after_the_earlier_ones() {
        assert_context!(scenario().await.decrypt, [["teams", "users"], "email"]);
    }
}
