//! A path segment is text that is not empty, with no control character,
//! and with no whitespace at its start or end.
//!
//! The key descriptor prints a segment as it is, or as `b64:` and the
//! base64 of its text. The descriptor does that for every text piece of a
//! context, as it did before a segment could be any text. So:
//!
//! | Path | Descriptor |
//! |---|---|
//! | `users`, then `email` | `users/email` |
//! | `users`, then `2fa_secret` | `users/b64:MmZhX3NlY3JldA==` |
//! | `a/b` | `b64:YS9i` |
//! | `a`, then `b` | `a/b` |
//!
//! A path of two segments has the context of the pair of the two texts.
//! An EQL value has that context for its table and its column. So the
//! path of a table and a column opens what EQL sealed, and asks for the
//! key under the same descriptor.

mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::label;
use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
use stack_encrypt::{
    segment, CipherText, ContextPiece, Describe, Description, Descriptor, Error, IntoContext,
    StackCipher, StackCipherText,
};

/// The value that every test encrypts.
const SECRET: &str = "JBSWY3DPEHPK3PXP";

/// One encrypted value, the cipher that encrypted it, and the descriptor
/// of each key that the cipher asked for to encrypt it.
struct Sealed {
    cipher: StackCipher<RecordingSource>,
    encrypted: StackCipherText,
    generated: Vec<String>,
}

impl Sealed {
    /// Open the ciphertext, the output `c`, under `context`, with the
    /// cipher alone.
    async fn open(self, context: impl IntoContext<'static>) -> Result<String, Error> {
        let ciphertext = match self.encrypted {
            CipherText::Map(outputs) => outputs
                .into_iter()
                .find(|(key, _)| key == "c")
                .map(|(_, node)| node)
                .expect("the encrypted value has an output `c`"),
            other => panic!("expected a map of outputs, got: {other:?}"),
        };
        self.cipher.decrypt(ciphertext, context).await
    }

    /// Decrypt the value as `declaration` says.
    async fn decrypt(
        self,
        declaration: impl DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<String>,
    ) -> Result<String, Error> {
        declaration.decrypt(self.encrypted, &self.cipher).await
    }
}

/// Encrypt [`SECRET`] as `declaration` says.
async fn seal(
    declaration: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<&'static str, Encrypted = StackCipherText>,
) -> Sealed {
    let (cipher, sent) = recording_cipher().await;
    let encrypted = declaration
        .encrypt(SECRET, &cipher.default_keyset())
        .await
        .expect("the declaration encrypts the value");
    let generated = sent.lock().expect("lock").generated();
    Sealed {
        cipher,
        encrypted,
        generated,
    }
}

/// The one descriptor that encrypting under `declaration` asks for.
async fn descriptor(
    declaration: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<&'static str, Encrypted = StackCipherText>,
) -> String {
    let generated = seal(declaration).await.generated;
    match generated.as_slice() {
        [one] => one.clone(),
        other => panic!("expected one key request, got: {other:?}"),
    }
}

mod given_segments_that_the_descriptor_prints_as_they_are {
    use super::*;

    #[tokio::test]
    async fn has_the_descriptor_that_it_had_before() {
        // The descriptor of this path before a segment could be any text
        // (`tests/encrypt_paths.rs`).
        assert_eq!(
            descriptor(ciphertext().path(segment!("users")).path(segment!("email"))).await,
            "users/email",
            "the descriptor should not change"
        );
    }

    #[tokio::test]
    async fn has_the_descriptor_of_the_pair_of_its_texts() {
        assert_eq!(
            descriptor(ciphertext().path(segment!("users")).path(segment!("email"))).await,
            Descriptor::of(("users", "email")).as_str(),
            "the path should be the pair `(users, email)`"
        );
    }
}

mod given_a_segment_that_the_descriptor_escapes {
    use super::*;

    fn secret() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<&'static str, Encrypted = StackCipherText>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<String> {
        ciphertext()
            .path(segment!("users"))
            .path(segment!("2fa_secret"))
    }

    #[tokio::test]
    async fn encrypts_and_decrypts() {
        let opened = seal(secret()).await.decrypt(secret()).await;

        assert_eq!(
            opened.expect("the declaration decrypts the value"),
            SECRET,
            "the value should round-trip"
        );
    }

    #[tokio::test]
    async fn escapes_the_segment_in_the_descriptor() {
        // The descriptor of the text pieces `users` and `2fa_secret`
        // before a segment could be any text.
        assert_eq!(
            descriptor(secret()).await,
            "users/b64:MmZhX3NlY3JldA==",
            "the segment `2fa_secret` should be escaped"
        );
    }

    #[tokio::test]
    async fn has_the_descriptor_of_the_pair_of_its_texts() {
        assert_eq!(
            descriptor(secret()).await,
            Descriptor::of(("users", "2fa_secret")).as_str(),
            "the path should have the descriptor of the pair `(users, 2fa_secret)`"
        );
    }

    #[tokio::test]
    async fn keeps_a_segment_with_the_separator_as_one_segment() {
        let sealed = seal(ciphertext().path(segment!("a/b"))).await;

        assert_eq!(
            sealed.generated,
            ["b64:YS9i"],
            "the segment `a/b` should be escaped as one segment"
        );
        assert_eq!(
            sealed.open("a/b").await.ok().as_deref(),
            Some(SECRET),
            "the context should be the text `a/b`"
        );
    }

    #[tokio::test]
    async fn escapes_a_segment_with_parentheses() {
        assert_eq!(
            descriptor(ciphertext().path(segment!("users (old)"))).await,
            Descriptor::of("users (old)").as_str(),
            "the segment should have the descriptor of its text"
        );
    }
}

mod given_two_paths_that_differ {
    use super::*;

    /// The descriptors of `first` and `second`.
    async fn both<A, B>(first: A, second: B) -> (String, String)
    where
        A: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<&'static str, Encrypted = StackCipherText>,
        B: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<&'static str, Encrypted = StackCipherText>,
    {
        (descriptor(first).await, descriptor(second).await)
    }

    #[tokio::test]
    async fn gives_one_segment_with_the_separator_another_descriptor_than_two_segments() {
        let (one, two) = both(
            ciphertext().path(segment!("a/b")),
            ciphertext().path(segment!("a")).path(segment!("b")),
        )
        .await;

        assert_eq!(
            (one.as_str(), two.as_str()),
            ("b64:YS9i", "a/b"),
            "`[a/b]` and `[a, b]` should have two descriptors"
        );
    }

    #[tokio::test]
    async fn gives_a_segment_another_descriptor_than_the_text_of_its_escaped_form() {
        let (escaped, written) = both(
            ciphertext().path(segment!("2fa")),
            ciphertext().path(segment!("b64:MmZh")),
        )
        .await;

        assert_eq!(escaped, "b64:MmZh", "the segment `2fa` should be escaped");
        assert_ne!(
            escaped, written,
            "the segment `b64:MmZh` should not have the descriptor of `2fa`"
        );
    }

    #[tokio::test]
    async fn gives_a_segment_that_begins_with_the_prefix_another_descriptor() {
        let (prefixed, plain) = both(
            ciphertext().path(segment!("b64:dXNlcnM")),
            ciphertext().path(segment!("users")),
        )
        .await;

        assert_eq!(plain, "users", "the segment `users` should be as it is");
        assert_ne!(
            prefixed, plain,
            "the segment `b64:dXNlcnM` should not have the descriptor of `users`"
        );
        assert!(
            prefixed.starts_with("b64:") && prefixed != "b64:dXNlcnM",
            "the segment `b64:dXNlcnM` should be escaped, got: {prefixed}"
        );
    }
}

/// The context of an EQL value: its table and its column, as EQL's
/// `Identifier` describes them.
struct Identifier {
    table: &'static str,
    column: &'static str,
}

impl Describe for Identifier {
    fn describe(&self) -> Description {
        Description::text(self.table).then_text(self.column)
    }
}

impl<'a> IntoContext<'a> for Identifier {
    fn into_context(self) -> ContextPiece<'a> {
        self.to_context()
    }
}

mod given_the_path_of_a_table_and_a_column {
    use super::*;

    /// Checks that the path `users`, then `column`, has the context and the
    /// descriptor of the EQL identifier of `users` and `column`.
    async fn is_the_context_of_the_identifier<D>(path: D, column: &'static str)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<&'static str, Encrypted = StackCipherText>,
    {
        let identifier = || Identifier {
            table: "users",
            column,
        };
        assert_eq!(
            identifier().to_context(),
            ("users", column).into_context(),
            "the identifier should be the pair of its two texts"
        );

        let sealed = seal(path).await;

        assert_eq!(
            sealed.generated,
            [identifier().descriptor().as_str()],
            "the path should have the descriptor of the identifier"
        );
        assert_eq!(
            sealed.open(identifier()).await.ok().as_deref(),
            Some(SECRET),
            "the context of the identifier should open what the path sealed"
        );
    }

    #[tokio::test]
    async fn has_the_context_of_the_identifier_for_a_column_that_is_printed_as_it_is() {
        is_the_context_of_the_identifier(
            ciphertext().path(segment!("users")).path(segment!("email")),
            "email",
        )
        .await;
    }

    #[tokio::test]
    async fn has_the_context_of_the_identifier_for_a_column_that_is_escaped() {
        is_the_context_of_the_identifier(
            ciphertext()
                .path(segment!("users"))
                .path(segment!("2fa_secret")),
            "2fa_secret",
        )
        .await;
    }

    #[tokio::test]
    async fn decrypts_what_was_sealed_under_the_identifier() {
        let (cipher, _) = recording_cipher().await;
        let ciphertext_node: StackCipherText = cipher
            .default_keyset()
            .encrypt_tree(
                String::from(SECRET),
                Identifier {
                    table: "users",
                    column: "2fa_secret",
                },
            )
            .await
            .expect("the cipher encrypts under the identifier");
        let encrypted = CipherText::Map(vec![("c".to_owned(), ciphertext_node)]);

        let opened: Result<String, _> = ciphertext()
            .path(segment!("users"))
            .path(segment!("2fa_secret"))
            .decrypt(encrypted, &cipher)
            .await;

        assert_eq!(
            opened.expect("the path decrypts what the identifier sealed"),
            SECRET,
            "the path should have the context of the identifier"
        );
    }
}

mod given_a_labelled_path_with_a_segment_that_the_descriptor_escapes {
    use super::*;

    fn labelled() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<&'static str, Encrypted = StackCipherText>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<String> {
        ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("2fa_secret")))
    }

    #[tokio::test]
    async fn encrypts_and_decrypts() {
        let opened = seal(labelled()).await.decrypt(labelled()).await;

        assert_eq!(
            opened.expect("the labelled path decrypts the value"),
            SECRET,
            "the value should round-trip"
        );
    }

    #[tokio::test]
    async fn writes_the_label_beside_the_ciphertext() {
        let sealed = seal(labelled()).await;

        let keys: Vec<&str> = match &sealed.encrypted {
            CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
            other => panic!("expected a map of outputs, got: {other:?}"),
        };
        assert_eq!(
            keys,
            ["c", "path"],
            "the encrypted value should have the ciphertext and the label of the path"
        );
    }

    #[tokio::test]
    async fn refuses_a_stored_path_that_differs() {
        // The stored label is `[users, 2fa_secret]`. The declaration says
        // `[users, 2fa_token]`.
        let other = ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("2fa_token")));

        let refused = seal(labelled()).await.decrypt(other).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "expected `Error::ContextMismatch`, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_the_stored_path_of_two_segments_that_it_looks_like() {
        // `[a/b]` and `[a, b]` are two paths. So the label of one is not
        // the label of the other.
        let one = ciphertext().path(label(segment!("a/b")));
        let two = ciphertext()
            .path(label(segment!("a")))
            .path(label(segment!("b")));

        let refused = seal(one).await.decrypt(two).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "expected `Error::ContextMismatch`, got: {refused:?}"
        );
    }
}
