//! The parts of a context: paths, partitions and binds.
//!
//! The types of a declaration allow the parts in one order: the paths,
//! then the partitions, then the binds. Each later part is nested after
//! the earlier ones:
//!
//! | Declaration | Context of the ciphertext |
//! |---|---|
//! | `.path(a).partition(p)` | `(a, p)` |
//! | `.path(a).path(b).partition(p)` | `((a, b), p)` |
//! | `.path(a).partition(p).bind(r)` | `((a, p), r)` |
//! | `.bind(r)` | `r` |
//!
//! The fake key source does not check a descriptor. So a test reads the
//! context from whether the ciphertext opens under it.
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::Scope;
use stack_encrypt::decrypt::DecryptionDeclaration;
use stack_encrypt::encrypt::{
    ciphertext, BindDeclaration as _, EncryptionDeclaration, PartitionDeclaration as _,
    PathDeclaration as _,
};
use stack_encrypt::{
    nonempty, segment, CallerContext, CipherText, Error, IntoContext, StackCipher, StackCipherText,
};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// One encrypted value, and the cipher that encrypted it.
struct Sealed {
    cipher: StackCipher<RecordingSource>,
    encrypted: StackCipherText,
}

impl Sealed {
    /// Open the ciphertext under `context`, with the cipher alone.
    async fn open(self, context: impl IntoContext<'static>) -> Result<String, Error> {
        let ciphertext = match self.encrypted {
            CipherText::Map(mut entries) if entries.len() == 1 && entries[0].0 == "c" => {
                entries.remove(0).1
            }
            other => panic!("expected one output under `c`, got: {other:?}"),
        };
        self.cipher.decrypt(ciphertext, context).await
    }

    /// Decrypt the value as `declaration` says.
    async fn decrypt(
        self,
        declaration: impl DecryptionDeclaration<GivenPartitions = (), GivenBinds = ()>,
    ) -> Result<String, Error> {
        declaration.decrypt(self.encrypted, &self.cipher).await
    }
}

/// Encrypt [`EMAIL`] as `declaration` says.
async fn seal(
    declaration: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>,
) -> Sealed {
    let (cipher, _) = recording_cipher().await;
    let encrypted = declaration
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the declaration seals the value");
    Sealed { cipher, encrypted }
}

mod given_two_paths_and_a_partition {
    use super::*;

    async fn scenario() -> Sealed {
        seal(
            ciphertext()
                .path(segment!("users"))
                .path(segment!("email"))
                .partition(nonempty!("tenant-a")),
        )
        .await
    }

    #[tokio::test]
    async fn seals_under_the_paths_then_the_partition() {
        let opened = scenario()
            .await
            .open((("users", "email"), "tenant-a"))
            .await;

        assert_eq!(
            opened.expect("`((users, email), tenant-a)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, email), tenant-a)`"
        );
    }

    #[tokio::test]
    async fn does_not_seal_under_another_nesting() {
        let opened = scenario()
            .await
            .open(("users", ("email", "tenant-a")))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(users, (email, tenant-a))`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(nonempty!("tenant-a"));

        let opened = scenario().await.decrypt(declaration).await;

        assert_eq!(
            opened.expect("the declaration opens what it sealed"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_with_another_partition() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(nonempty!("tenant-b"));

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another tenant, got: {opened:?}"
        );
    }
}

mod given_two_partitions {
    use super::*;

    #[tokio::test]
    async fn seals_under_them_in_the_order_of_the_calls() {
        let sealed = seal(
            ciphertext()
                .path(segment!("users"))
                .partition(nonempty!("eu"))
                .partition(7u64),
        )
        .await;

        let opened = sealed.open((("users", "eu"), 7u64)).await;

        assert_eq!(
            opened.expect("`((users, eu), 7)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, eu), 7)`"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_with_the_partitions_in_the_other_order() {
        let sealed = seal(
            ciphertext()
                .path(segment!("users"))
                .partition(nonempty!("eu"))
                .partition(7u64),
        )
        .await;
        let other_order = ciphertext()
            .path(segment!("users"))
            .partition(7u64)
            .partition(nonempty!("eu"));

        let opened = sealed.decrypt(other_order).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for the other order, got: {opened:?}"
        );
    }
}

mod given_a_path_a_partition_and_a_bind {
    use super::*;

    async fn scenario() -> Sealed {
        seal(
            ciphertext()
                .path(segment!("users"))
                .partition(nonempty!("tenant-a"))
                .bind(42u64),
        )
        .await
    }

    #[tokio::test]
    async fn seals_under_the_path_then_the_partition_then_the_bind() {
        let opened = scenario().await.open((("users", "tenant-a"), 42u64)).await;

        assert_eq!(
            opened.expect("`((users, tenant-a), 42)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, tenant-a), 42)`"
        );
    }

    #[tokio::test]
    async fn seals_under_the_context_that_a_scope_and_a_bind_give_today() {
        // The same parts, with the combinators that a record uses today:
        // the field's own context, a scope from the caller, and a bind.
        let today = CallerContext::from(Scope::new("tenant-a").bind(42u64))
            .extend(nonempty!("users"))
            .stored();

        let opened = scenario().await.open(today).await;

        assert_eq!(
            opened.expect("the context of today's combinators opens the ciphertext"),
            EMAIL,
            "the declaration and today's combinators should give one context"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .partition(nonempty!("tenant-a"))
            .bind(42u64);

        let opened = scenario().await.decrypt(declaration).await;

        assert_eq!(
            opened.expect("the declaration opens what it sealed"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_with_another_bind() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .partition(nonempty!("tenant-a"))
            .bind(43u64);

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another record, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_without_the_bind() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .partition(nonempty!("tenant-a"));

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` with no bind, got: {opened:?}"
        );
    }
}

mod given_a_bind_alone {
    use super::*;

    #[tokio::test]
    async fn seals_under_that_bind() {
        let opened = seal(ciphertext().bind(42u64)).await.open(42u64).await;

        assert_eq!(
            opened.expect("the bind alone opens the ciphertext"),
            EMAIL,
            "a bind alone should be the context of a ciphertext"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let sealed = seal(ciphertext().bind(42u64)).await;

        let opened = sealed.decrypt(ciphertext().bind(42u64)).await;

        assert_eq!(
            opened.expect("the declaration opens what it sealed"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }
}

mod given_two_binds {
    use super::*;

    #[tokio::test]
    async fn seals_under_them_in_the_order_of_the_calls() {
        let sealed = seal(
            ciphertext()
                .path(segment!("users"))
                .bind(nonempty!("record-7"))
                .bind(2u8),
        )
        .await;

        let opened = sealed.open((("users", "record-7"), 2u8)).await;

        assert_eq!(
            opened.expect("`((users, record-7), 2)` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, record-7), 2)`"
        );
    }
}
