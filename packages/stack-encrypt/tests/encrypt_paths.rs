//! The paths of a declaration, in the context of its ciphertext.
//!
//! Each `path` call adds one part to the context. The parts are in the
//! order of the calls. Each later part is nested after the earlier ones:
//!
//! | Declaration | Context |
//! |---|---|
//! | `.path(a)` | `a` |
//! | `.path(a).path(b)` | `(a, b)` |
//! | `.path(a).path(b).path(c)` | `((a, b), c)` |
//!
//! The tests read the context in two places:
//!
//! - the descriptor that the data key is requested under;
//! - the context that opens the ciphertext. The fake key source does not
//!   check a descriptor, so a wrong context fails at the AEAD.
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
use stack_encrypt::{
    segment, CipherText, Description, Error, IntoContext, StackCipher, StackCipherText,
};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// One sealed value, and what the test needs to check its context.
struct Sealed {
    cipher: StackCipher<RecordingSource>,
    ciphertext: StackCipherText,
    /// The descriptor of each data key that was requested.
    descriptors: Vec<String>,
}

impl Sealed {
    /// Open the ciphertext under `context`.
    async fn open(self, context: impl IntoContext<'static>) -> Result<String, Error> {
        self.cipher.decrypt(self.ciphertext, context).await
    }
}

/// Seal [`EMAIL`] as `declaration` says.
async fn seal(
    declaration: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<&'static str, Encrypted = StackCipherText>,
) -> Sealed {
    let (cipher, sent) = recording_cipher().await;
    let outputs = declaration
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration seals the value");
    let descriptors = sent.lock().expect("lock").generated();
    Sealed {
        cipher,
        ciphertext: only_ciphertext(outputs),
        descriptors,
    }
}

/// The ciphertext of `outputs`. It is the one output, under `c`.
fn only_ciphertext(outputs: StackCipherText) -> StackCipherText {
    match outputs {
        CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == "c" => {
            entries.remove(0).1
        }
        other => panic!("expected one output under `c`, got: {other:?}"),
    }
}

mod given_one_path {
    use super::*;

    async fn scenario() -> Sealed {
        seal(ciphertext().path(segment!("users"))).await
    }

    #[tokio::test]
    async fn requests_the_key_under_that_path() {
        let sealed = scenario().await;

        assert_eq!(
            sealed.descriptors,
            ["users"],
            "one path is the whole context"
        );
    }

    #[tokio::test]
    async fn opens_under_that_path() {
        let opened = scenario().await.open("users").await;

        assert_eq!(
            opened.expect("the path opens the ciphertext"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }
}

mod given_two_paths {
    use super::*;

    async fn scenario() -> Sealed {
        seal(ciphertext().path(segment!("users")).path(segment!("email"))).await
    }

    #[tokio::test]
    async fn requests_the_key_under_the_first_path_then_the_second() {
        let sealed = scenario().await;

        assert_eq!(
            sealed.descriptors,
            ["users/email"],
            "the paths should be in the order of the calls"
        );
    }

    #[tokio::test]
    async fn opens_under_the_first_path_then_the_second() {
        let opened = scenario().await.open(("users", "email")).await;

        assert_eq!(
            opened.expect("`(users, email)` opens the ciphertext"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_the_paths_in_the_other_order() {
        let opened = scenario().await.open(("email", "users")).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(email, users)`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_the_first_path_alone() {
        let opened = scenario().await.open("users").await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `users`, got: {opened:?}"
        );
    }
}

mod given_three_paths {
    use super::*;

    async fn scenario() -> Sealed {
        seal(
            ciphertext()
                .path(segment!("teams"))
                .path(segment!("users"))
                .path(segment!("email")),
        )
        .await
    }

    #[tokio::test]
    async fn requests_the_key_under_each_later_path_nested_after_the_earlier_ones() {
        let sealed = scenario().await;

        assert_eq!(
            sealed.descriptors,
            ["(teams/users)/email"],
            "three paths should give `((teams, users), email)`"
        );
    }

    #[tokio::test]
    async fn opens_under_each_later_path_nested_after_the_earlier_ones() {
        let opened = scenario().await.open((("teams", "users"), "email")).await;

        assert_eq!(
            opened.expect("`((teams, users), email)` opens the ciphertext"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_the_later_paths_nested_first() {
        let opened = scenario().await.open(("teams", ("users", "email"))).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(teams, (users, email))`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_one_list_of_the_three_paths() {
        let flat = Description::text("teams")
            .then_text("users")
            .then_text("email");

        let opened = scenario().await.open(flat).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(teams, users, email)`, got: {opened:?}"
        );
    }
}
