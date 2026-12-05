use super::*;
use stack_auth::{AuthError, AuthStrategyFn, ServiceToken};
use stack_kms::{ClientKey, KeyProviderError, StaticKeyProvider};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use uuid::Uuid;

/// An empty temporary profile directory, removed when dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("stack-encrypt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_temp_profile_directory_is_removed_when_dropped() {
    let dir = TempDir::new();
    let path = dir.0.clone();
    assert!(path.exists(), "the profile directory was not created");

    drop(dir);

    assert!(!path.exists(), "temp profile directory was left behind");
}

/// Runs `future` to completion with the given `CS_CLIENT_ID`,
/// `CS_CLIENT_KEY`, and `CS_WORKSPACE_CRN`. The profile directory is
/// empty. Every other variable the credential lookup reads is unset.
fn run_with_env<F: Future>(
    client_id_and_key: Option<&str>,
    workspace_crn: Option<&str>,
    future: impl FnOnce() -> F,
) -> F::Output {
    let profile = TempDir::new();
    temp_env::with_vars(
        [
            ("CS_CLIENT_ID", client_id_and_key),
            ("CS_CLIENT_KEY", client_id_and_key),
            ("CS_WORKSPACE_CRN", workspace_crn),
            ("CS_CONFIG_PATH", profile.0.to_str()),
            ("CS_CLIENT_ACCESS_KEY", None),
            ("CS_ZEROKMS_HOST", None),
            ("CS_VITUR_HOST", None),
        ],
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(future())
        },
    )
}

type RefusingStrategy = AuthStrategyFn<
    Box<dyn Fn() -> std::future::Ready<Result<ServiceToken, AuthError>> + Send + Sync>,
>;

/// A strategy that never has a token, and counts how often it is asked
/// for one. A cipher built from it stops at its first ZeroKMS request.
fn refusing() -> (Arc<AtomicUsize>, RefusingStrategy) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let strategy = AuthStrategyFn::new(Box::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Err(AuthError::NotAuthenticated(
            stack_auth::NotAuthenticated,
        )))
    }) as Box<dyn Fn() -> _ + Send + Sync>);
    (asked, strategy)
}

/// A key provider that has no key, and counts how often it is asked for
/// one.
struct NoKey(Arc<AtomicUsize>);

impl KeyProvider for NoKey {
    async fn client_key(&self) -> Result<ClientKey, KeyProviderError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(KeyProviderError::NotConfigured(
            "no key in this test".into(),
        ))
    }
}

/// The builder error inside an [`Error::Config`].
fn builder_error(error: &Error) -> &stack_kms::StackKmsBuilderError {
    match error {
        Error::Config(source) => source
            .downcast_ref::<stack_kms::StackKmsBuilderError>()
            .unwrap_or_else(|| panic!("expected a StackKmsBuilderError, got: {source:?}")),
        other => panic!("expected Error::Config, got: {other:?}"),
    }
}

fn is_the_strategys_refusal(result: &Result<(), Error>) -> bool {
    matches!(
        result,
        Err(Error::Kms(stack_kms::Error::Auth(
            AuthError::NotAuthenticated(_)
        )))
    )
}

mod auth_strategy {
    use super::*;

    #[test]
    fn init_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let (_asked, strategy) = refusing();
        let init = StackCipher::builder()
            .auth_strategy(strategy)
            .key_provider(StaticKeyProvider::new(ClientKey::generate_for_test()))
            .init();
        assert_send(&init);
    }

    #[test]
    fn the_given_strategy_makes_the_first_request() {
        let (asked, strategy) = refusing();
        let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

        let result = run_with_env(None, None, || {
            StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(provider)
                .init()
        })
        .map(|_| ());

        assert!(
            is_the_strategys_refusal(&result),
            "the strategy's refusal must be returned, got: {result:?}"
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the request that loads the default keyset asks for one token"
        );
    }

    #[test]
    fn the_client_key_in_the_environment_is_not_read() {
        // Reading these values would fail `init` with `Error::Config`.
        let (_asked, strategy) = refusing();
        let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

        let result = run_with_env(Some("not-a-client-key"), None, || {
            StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(provider)
                .init()
        })
        .map(|_| ());

        assert!(
            is_the_strategys_refusal(&result),
            "only the given provider's key must be used, got: {result:?}"
        );
    }

    #[test]
    fn a_provider_with_no_key_is_a_config_error_before_any_token() {
        let (asked, strategy) = refusing();
        let key_asked = Arc::new(AtomicUsize::new(0));
        let provider = NoKey(Arc::clone(&key_asked));

        let error = run_with_env(None, None, || {
            StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(provider)
                .init()
        })
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                builder_error(&error),
                stack_kms::StackKmsBuilderError::KeyProvider(KeyProviderError::NotConfigured(_))
            ),
            "the provider's error must be returned, got: {error:?}"
        );
        assert_eq!(
            key_asked.load(Ordering::SeqCst),
            1,
            "the provider is asked once"
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "no token is asked for without a client key"
        );
    }

    #[test]
    fn the_builder_settings_are_kept() {
        let (_asked, strategy) = refusing();

        let size = NonZeroUsize::new(7).unwrap();
        let name_ttl = Duration::from_secs(11);

        let builder = StackCipher::builder()
            .keyset_cache_size(size)
            .keyset_name_ttl(name_ttl)
            .auth_strategy(strategy)
            .key_provider(StaticKeyProvider::new(ClientKey::generate_for_test()));

        assert_eq!(builder.cache_size, size, "the cache size must be kept");
        assert_eq!(builder.name_ttl, name_ttl, "the name TTL must be kept");
    }
}

mod auth_strategy_that_takes_a_credential {
    use super::*;
    use stack_auth::{CredentialAuthStrategy, SecretToken};

    /// What a [`TakesCredential`] strategy was asked for.
    #[derive(Default)]
    struct Asks {
        with_credential: Mutex<Vec<String>>,
    }

    impl Asks {
        fn with_credential(&self) -> Vec<String> {
            self.with_credential.lock().unwrap().clone()
        }
    }

    /// A strategy with no credential of its own: each call brings one,
    /// and there is no way to ask it for a token without one. It
    /// records every ask. It never has a token, so a cipher built from
    /// it stops at its first ZeroKMS request.
    struct TakesCredential(Arc<Asks>);

    impl stack_auth::StrategyKind for &TakesCredential {
        type Kind = stack_auth::CredentialPerCall;
    }

    impl CredentialAuthStrategy for &TakesCredential {
        async fn get_token_with_credential(
            self,
            credential: SecretToken,
        ) -> Result<ServiceToken, AuthError> {
            self.0
                .with_credential
                .lock()
                .unwrap()
                .push(credential.as_str().to_string());
            Err(AuthError::NotAuthenticated(stack_auth::NotAuthenticated))
        }
    }

    fn takes_credential() -> (Arc<Asks>, TakesCredential) {
        let asks = Arc::new(Asks::default());
        (Arc::clone(&asks), TakesCredential(asks))
    }

    /// A key provider that has a key, and counts how often it is asked
    /// for one.
    struct HasKey(Arc<AtomicUsize>);

    impl KeyProvider for HasKey {
        async fn client_key(&self) -> Result<ClientKey, KeyProviderError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ClientKey::generate_for_test())
        }
    }

    #[test]
    fn init_returns_a_cipher_that_has_loaded_no_keyset() {
        let (asks, strategy) = takes_credential();
        let key_asked = Arc::new(AtomicUsize::new(0));
        let provider = HasKey(Arc::clone(&key_asked));

        let cipher = run_with_env(None, None, || {
            StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(provider)
                .init()
        })
        .expect("init needs no token from a strategy that has none of its own");

        assert!(
            format!("{cipher:?}").contains("default_keyset_id: None"),
            "no keyset is loaded yet, got: {cipher:?}"
        );
        assert_eq!(
            key_asked.load(Ordering::SeqCst),
            1,
            "the provider is asked once"
        );
        assert!(
            asks.with_credential().is_empty(),
            "init has no credential, so it asks for no token"
        );
    }

    #[test]
    fn the_first_credential_is_the_one_the_strategy_is_asked_with() {
        let (asks, strategy) = takes_credential();
        let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

        let (result, debug) = run_with_env(None, None, || async move {
            let cipher = StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(provider)
                .init()
                .await
                .expect("init needs no token from a strategy that has none of its own");
            let result = cipher
                .default_keyset()
                .keyset_id()
                .with_credential(SecretToken::new("alice.jwt"))
                .await
                .map(|_| ());
            (result, format!("{cipher:?}"))
        });

        assert!(
            is_the_strategys_refusal(&result),
            "the strategy's refusal must be returned, got: {result:?}"
        );
        assert_eq!(
            asks.with_credential(),
            ["alice.jwt"],
            "the default keyset is loaded with the credential given"
        );
        assert!(
            debug.contains("default_keyset_id: None"),
            "a refused load leaves the default keyset unloaded, got: {debug}"
        );
    }
}

mod with_detected_credentials {
    use super::*;

    #[test]
    fn given_no_credentials_is_not_authenticated() {
        let error = run_with_env(None, None, StackCipher::with_detected_credentials)
            .map(|_| ())
            .unwrap_err();

        assert!(
            matches!(
                builder_error(&error),
                stack_kms::StackKmsBuilderError::Auth(AuthError::NotAuthenticated(_))
            ),
            "no access key and no session is detected, got: {error:?}"
        );
    }

    #[test]
    fn given_an_unparseable_cs_workspace_crn_is_invalid_crn() {
        let error = run_with_env(
            None,
            Some("not-a-crn"),
            StackCipher::with_detected_credentials,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                builder_error(&error),
                stack_kms::StackKmsBuilderError::Auth(AuthError::InvalidCrn(_))
            ),
            "an unparseable CRN is reported, not ignored, got: {error:?}"
        );
    }
}
