//! The components of a context: paths, a partition and a bind.
//!
//! The types of a declaration allow the components in one order: one or more
//! paths, then at most one partition, then at most one bind. A path is
//! text. A partition or a bind is a pair of its name and its value. Each
//! later component is nested after the earlier ones:
//!
//! | Declaration | Context of the ciphertext |
//! |---|---|
//! | `.path(a).partition(TenantId(t))` | `(a, (tenant_id, t))` |
//! | `.path(a).path(b).partition(TenantId(t))` | `((a, b), (tenant_id, t))` |
//! | `.path(a).bind(UniqueId(u))` | `(a, (unique_id, u))` |
//! | `.path(a).partition(TenantId(t)).bind(UniqueId(u))` | `((a, (tenant_id, t)), (unique_id, u))` |
//!
//! The fake key source does not check a descriptor. So a test reads the
//! context from whether the ciphertext opens under it.
mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::{Scope, TenantId, UniqueId};
use stack_encrypt::decrypt::{DecryptionDeclaration, Decrypts};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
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
        declaration: impl DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<String>,
    ) -> Result<String, Error> {
        declaration.decrypt(self.encrypted, &self.cipher).await
    }
}

/// Encrypt [`EMAIL`] as `declaration` says.
async fn seal(
    declaration: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<&'static str, Encrypted = StackCipherText>,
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
                .partition(TenantId(nonempty!("acme"))),
        )
        .await
    }

    #[tokio::test]
    async fn seals_under_the_paths_then_the_named_partition() {
        let opened = scenario()
            .await
            .open((("users", "email"), ("tenant_id", "acme")))
            .await;

        assert_eq!(
            opened.expect("`((users, email), (tenant_id, acme))` opens the ciphertext"),
            EMAIL,
            "the context should be `((users, email), (tenant_id, acme))`"
        );
    }

    #[tokio::test]
    async fn does_not_seal_under_the_partition_with_no_name() {
        let opened = scenario().await.open((("users", "email"), "acme")).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `((users, email), acme)`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_seal_under_another_nesting() {
        let opened = scenario()
            .await
            .open(("users", ("email", ("tenant_id", "acme"))))
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under `(users, (email, (tenant_id, acme)))`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(nonempty!("acme")));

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
            .partition(TenantId(nonempty!("globex")));

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another tenant, got: {opened:?}"
        );
    }
}

mod given_a_partition_with_the_text_of_a_path {
    use super::*;

    /// `.path(users).partition(TenantId(email))`: the value of the
    /// partition is the name of a column.
    async fn scenario() -> Sealed {
        seal(
            ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("email"))),
        )
        .await
    }

    #[tokio::test]
    async fn does_not_decrypt_as_the_two_paths() {
        let column = ciphertext().path(segment!("users")).path(segment!("email"));

        let opened = scenario().await.decrypt(column).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a path should never open a value of a partition, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_as_a_bind_with_the_same_value() {
        let bound = ciphertext()
            .path(segment!("users"))
            .bind(UniqueId(nonempty!("email")));

        let opened = scenario().await.decrypt(bound).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a bind should never open a value of a partition, got: {opened:?}"
        );
    }
}

mod given_a_path_a_partition_and_a_bind {
    use super::*;

    async fn scenario() -> Sealed {
        seal(
            ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme")))
                .bind(UniqueId(42u64)),
        )
        .await
    }

    #[tokio::test]
    async fn seals_under_the_path_then_the_partition_then_the_bind() {
        let opened = scenario()
            .await
            .open((("users", ("tenant_id", "acme")), ("unique_id", 42u64)))
            .await;

        assert_eq!(
            opened.expect("the three components in order open the ciphertext"),
            EMAIL,
            "the context should be `((users, (tenant_id, acme)), (unique_id, 42))`"
        );
    }

    #[tokio::test]
    async fn does_not_seal_under_the_context_that_a_scope_and_a_bind_give() {
        // The same values, with the older combinators of a record: the
        // field's own context, a `Scope` from the caller, and a `Bind`. Each
        // of the two is in a context as the bare value. A partition or a
        // bind is the pair of its name and its value. So the two contexts
        // differ, and a value that is sealed under one does not open under
        // the other.
        let record = CallerContext::from(Scope::new("acme").bind(42u64))
            .extend(nonempty!("users"))
            .stored();

        let opened = scenario().await.open(record).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` under the context of a `Scope` and a `Bind`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(nonempty!("acme")))
            .bind(UniqueId(42u64));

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
            .partition(TenantId(nonempty!("acme")))
            .bind(UniqueId(43u64));

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` for another unique ID, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_without_the_bind() {
        let declaration = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(nonempty!("acme")));

        let opened = scenario().await.decrypt(declaration).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "expected `Error::Aead` with no bind, got: {opened:?}"
        );
    }
}

mod given_a_path_and_a_bind {
    use super::*;

    #[tokio::test]
    async fn seals_under_the_path_then_the_named_bind() {
        let sealed = seal(ciphertext().path(segment!("users")).bind(UniqueId(42u64))).await;

        let opened = sealed.open(("users", ("unique_id", 42u64))).await;

        assert_eq!(
            opened.expect("`(users, (unique_id, 42))` opens the ciphertext"),
            EMAIL,
            "the context should be `(users, (unique_id, 42))`"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let declaration = || ciphertext().path(segment!("users")).bind(UniqueId(42u64));
        let sealed = seal(declaration()).await;

        let opened = sealed.decrypt(declaration()).await;

        assert_eq!(
            opened.expect("the declaration opens what it sealed"),
            EMAIL,
            "the opened value should be the sealed value"
        );
    }
}
