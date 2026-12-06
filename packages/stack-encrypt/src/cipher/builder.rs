//! The builder of a [`StackCipher`]: [`StackCipherBuilder`], and the states
//! it passes through before `init`.

use std::num::NonZeroUsize;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[cfg(feature = "http")]
use stack_kms::{KeyProvider, StackKms, StackKmsBuilder};
#[cfg(feature = "test-support")]
use vitaminc_protected::Protected;

use crate::cipher::credential::KeySource;
use crate::cipher::keyset::{KeysetCache, DEFAULT_NAME_TTL};
use crate::{Error, StackCipher};

/// The state of a [`StackCipherBuilder`] that has not been given a data-key
/// source. The builder has no `init` in this state: name the source first,
/// with [`kms`](StackCipherBuilder::kms) or, with the `http` feature,
/// `auth_strategy`.
pub struct NoKms;

/// The state of a [`StackCipherBuilder`] after
/// [`kms`](StackCipherBuilder::kms): `K` is the key source the cipher will
/// make its key requests through.
pub struct WithKeySource<K> {
    key_source: K,
}

/// The state of a [`StackCipherBuilder`] after
/// [`auth_strategy`](StackCipherBuilder::auth_strategy).
///
/// `C` is the auth strategy. `P` is the key provider. `P` is `()` until
/// [`key_provider`](StackCipherBuilder::key_provider) names one.
#[cfg(feature = "http")]
pub struct WithAuthStrategy<C, P = ()> {
    strategy: C,
    key_provider: P,
}

/// Builder for a [`StackCipher`]. Start with [`StackCipherBuilder::new`] (or
/// its alias [`StackCipher::builder`]).
pub struct StackCipherBuilder<K = NoKms> {
    kms: K,
    cache_size: NonZeroUsize,
    name_ttl: Duration,
    #[cfg(feature = "test-support")]
    json_seed: Option<Protected<[u8; 32]>>,
}

impl StackCipherBuilder<NoKms> {
    /// Start building a cipher: name its data-key source, and set its
    /// options.
    ///
    /// The `K = NoKms` type default makes this resolve without a type
    /// annotation whether or not the `http` feature is on.
    pub fn new() -> Self {
        Self {
            kms: NoKms,
            cache_size: KeysetCache::DEFAULT_CAPACITY,
            name_ttl: DEFAULT_NAME_TTL,
            #[cfg(feature = "test-support")]
            json_seed: None,
        }
    }
}

impl Default for StackCipherBuilder<NoKms> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> StackCipherBuilder<K> {
    /// How many keysets beyond the default the cipher keeps loaded
    /// (default 1024). A process serving more tenants than this reloads a
    /// keyset's index key from ZeroKMS when it comes back into use; nothing
    /// stored depends on the cache, so the bound only trades memory for
    /// round trips. See [`StackCipher::keyset`].
    pub fn keyset_cache_size(mut self, size: NonZeroUsize) -> Self {
        self.cache_size = size;
        self
    }

    /// How long a keyset selected by name is trusted to still be the keyset
    /// that name resolved to (default five minutes, [`DEFAULT_NAME_TTL`]).
    /// ZeroKMS allows a keyset to be renamed; within the window a rename is
    /// invisible to a running process, after it the next selection by that
    /// name asks ZeroKMS again. `Duration::ZERO` makes every selection by
    /// name a round trip; selection by id is never affected. See
    /// [`StackCipher::keyset`].
    ///
    /// [`DEFAULT_NAME_TTL`]: crate::cipher::keyset::DEFAULT_NAME_TTL
    pub fn keyset_name_ttl(mut self, ttl: Duration) -> Self {
        self.name_ttl = ttl;
        self
    }

    /// Test support: draw every permutation the JSON index needs (the
    /// stored order of each document it seals, its objects' member
    /// ordinals, the order each query's selectors are sent in) from one
    /// generator started at `seed`,
    /// so that a run sealing the same documents in the same sequence draws
    /// the same permutations and a fixture can pin them. Paired with the
    /// deterministic key source (`kms::DeterministicSource`).
    ///
    /// Never for data: the permutations are drawn from the operating
    /// system's entropy so that they say nothing, and one that follows from
    /// a known seed hides nothing of a document's shape.
    #[cfg(feature = "test-support")]
    pub fn json_seed(mut self, seed: [u8; 32]) -> Self {
        self.json_seed = Some(Protected::new(seed));
        self
    }
}

impl StackCipherBuilder<NoKms> {
    /// Use the data-key source `kms`.
    ///
    /// Pass a [`kms::StackKms`](crate::kms::StackKms) that you built yourself
    /// to choose the transport settings, such as the timeouts or the ZeroKMS
    /// endpoint. Build one with `stack_encrypt::kms::StackKmsBuilder`, or
    /// with your host's own transport. To choose only the auth strategy and
    /// the client key, use `auth_strategy` (with the `http` feature). Tests
    /// pass a `stack_encrypt::kms::FakeDataKeySource` here.
    pub fn kms<K>(self, kms: K) -> StackCipherBuilder<WithKeySource<K>> {
        self.with_state(WithKeySource { key_source: kms })
    }

    /// This builder's options, in the state `state`.
    fn with_state<S>(self, state: S) -> StackCipherBuilder<S> {
        StackCipherBuilder {
            kms: state,
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
    }

    /// Get ZeroKMS tokens from `strategy`.
    ///
    /// Pass any strategy here. For example:
    ///
    /// - An [`OidcFederationStrategy`](stack_auth::OidcFederationStrategy)
    ///   exchanges the JWT of a user signed in to your application for a
    ///   CipherStash token. ZeroKMS then receives each request as that user.
    /// - An `AccessKeyStrategy` uses an access key that your program has.
    /// - An `AuthStrategyFn` calls a function of your own.
    ///
    /// A ZeroKMS client also needs a client key, and the strategy does not
    /// choose one. Call [`key_provider`](StackCipherBuilder::key_provider)
    /// next to say where the client key comes from. The builder has no
    /// `init` until you do.
    ///
    /// To choose the transport settings as well, such as the timeouts or the
    /// ZeroKMS endpoint, build the [`StackKms`] yourself and pass it to
    /// [`kms`](Self::kms).
    ///
    /// # When the cipher makes requests
    ///
    /// `init` loads the index key of the default keyset, with one request to
    /// ZeroKMS. That request needs a token, so call `init` where the
    /// strategy can return one. Some strategies return the token of the user
    /// who made the current request. Call `init` for such a strategy while
    /// your program handles a request.
    ///
    /// A strategy that takes a credential with each call does not need
    /// that. An
    /// [`OidcFederationStrategy`](stack_auth::OidcFederationStrategy) built
    /// with `credential_per_call` is one. For such a strategy, `init` makes
    /// no request, so call `init` at startup. Then attach each caller's
    /// credential to the call
    /// ([`Pending::with_credential`](crate::Pending::with_credential)). A
    /// call without one does not compile. The first call on a keyset that
    /// is awaited loads that keyset, with the credential of that call. The
    /// default keyset is loaded the same way.
    ///
    /// After `init`, the cipher asks the strategy for a token on every
    /// ZeroKMS request. ZeroKMS therefore receives each data key request as
    /// the user that the strategy returns a token for.
    ///
    /// Index keys are different. `init` loads the default keyset's index key
    /// once, with the token of the user who called `init`. The cipher uses
    /// that key for every later user. The first user to select another
    /// keyset loads that keyset's index key, and the cipher keeps it. See
    /// [`StackCipher::keyset`].
    ///
    /// So the ZeroKMS log shows each data key request under its own user,
    /// and the load of a keyset's index key once, under the user that
    /// needed it first. Query terms are derived locally from that key and
    /// make no request. Which keysets can be used does not differ between
    /// users: ZeroKMS grants a keyset to a client, and a cipher has one
    /// client.
    ///
    /// # Example
    ///
    /// This example encrypts and decrypts as the user signed in to your
    /// application, with
    /// [OIDC federation](stack_auth::OidcFederationStrategy).
    ///
    /// ```no_run
    /// use stack_auth::{AuthError, OidcFederationStrategy, OidcProviderFn, SecretToken};
    /// use stack_encrypt::kms::EnvKeyProvider;
    /// use stack_encrypt::StackCipher;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let provider = OidcProviderFn::new(|| async {
    ///     // Return the JWT of the user who made the current request. Get it
    ///     // from your identity provider's SDK, or from the request.
    ///     Ok::<_, AuthError>(SecretToken::new("header.payload.signature".to_string()))
    /// });
    /// // The workspace is `CS_WORKSPACE_CRN`, or the CLI's current workspace.
    /// let strategy = OidcFederationStrategy::with_detected_workspace(provider)?;
    ///
    /// // Run this while your program handles a request. `init` asks the
    /// // provider for the JWT of that request's user.
    /// let cipher = StackCipher::builder()
    ///     .auth_strategy(strategy)
    ///     .key_provider(EnvKeyProvider)
    ///     .init()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "http")]
    pub fn auth_strategy<C>(self, strategy: C) -> StackCipherBuilder<WithAuthStrategy<C>>
    where
        C: stack_auth::AuthStrategyBounds,
    {
        self.with_state(WithAuthStrategy {
            strategy,
            key_provider: (),
        })
    }
}

#[cfg(feature = "http")]
impl<C> StackCipherBuilder<WithAuthStrategy<C>> {
    /// Load the client key from `provider`.
    ///
    /// ZeroKMS needs a client key as well as a token. After
    /// [`auth_strategy`](StackCipherBuilder::auth_strategy), the builder
    /// only reads a client key from the source you name here. The providers
    /// are in [`kms`](crate::kms):
    ///
    /// - `EnvKeyProvider` reads `CS_CLIENT_ID` and `CS_CLIENT_KEY`.
    /// - `ProfileKeyProvider` reads the key that `npx stash auth login`
    ///   saved. `ProfileKeyProvider` exists on native targets only.
    /// - `StaticKeyProvider` wraps a `ClientKey` that your program already
    ///   has.
    /// - `FallbackKeyProvider` tries one provider, then another.
    ///
    /// The client key must belong to the workspace that the strategy's
    /// tokens are for.
    ///
    /// The builder still reads one setting from the environment: the
    /// ZeroKMS endpoint, from `CS_ZEROKMS_HOST`, if it is set. Each request
    /// sends the token to that endpoint. The client key stays in your
    /// program. To choose the endpoint in code, build a [`StackKms`] with
    /// [`with_base_url`](crate::kms::StackKmsBuilder::with_base_url) and pass
    /// it to [`kms`](StackCipherBuilder::kms).
    pub fn key_provider<P: KeyProvider>(
        self,
        provider: P,
    ) -> StackCipherBuilder<WithAuthStrategy<C, P>> {
        StackCipherBuilder {
            kms: WithAuthStrategy {
                strategy: self.kms.strategy,
                key_provider: provider,
            },
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
    }
}

#[cfg(feature = "http")]
impl<C, P> StackCipherBuilder<WithAuthStrategy<C, P>>
where
    C: stack_auth::AuthStrategyBounds,
    P: KeyProvider,
{
    /// Build a ZeroKMS client from the
    /// [auth strategy](StackCipherBuilder::auth_strategy) and the
    /// [key provider](StackCipherBuilder::key_provider), then resolve the
    /// default keyset and load its index key.
    ///
    /// # Errors
    ///
    /// - [`Error::Config`] if the key provider cannot load a client key, or
    ///   if `CS_ZEROKMS_HOST` is set to a URL that cannot be used.
    /// - [`Error::Kms`] if the strategy cannot return a token, or if ZeroKMS
    ///   refuses the request that loads the default keyset. A strategy that
    ///   takes a credential with each call makes no request here: see
    ///   [`init`](StackCipherBuilder::init) on a key source.
    ///
    /// `I` is never written: it follows from the strategy. See
    /// [`KeySource`].
    pub async fn init<I>(self) -> Result<StackCipher<StackKms<C>>, Error>
    where
        StackKms<C>: KeySource<I>,
    {
        let WithAuthStrategy {
            strategy,
            key_provider,
        } = self.kms;
        let kms = StackKmsBuilder::new(strategy)
            .with_key_provider(key_provider)
            .build()
            .await?;
        StackCipherBuilder {
            kms: WithKeySource { key_source: kms },
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
        .init()
        .await
    }
}

impl<K> StackCipherBuilder<K> {
    /// The randomness the cipher's JSON index draws from: the seeded stream
    /// under `test-support` when one was given, entropy otherwise.
    fn json_randomness(&self) -> crate::index::json::Randomness {
        #[cfg(feature = "test-support")]
        if let Some(seed) = &self.json_seed {
            return crate::index::json::Randomness::seeded(seed.clone());
        }
        crate::index::json::Randomness::from_entropy()
    }
}

impl<K> StackCipherBuilder<WithKeySource<K>> {
    /// Build the cipher, and load the index key of the client's default
    /// keyset. The load is one request to ZeroKMS. Every other keyset loads
    /// when it is first selected.
    ///
    /// The request is made as the key source's own identity, so it checks
    /// the credentials too: a wrong access key fails here, at startup.
    ///
    /// `I` is never written: it follows from the key source. See
    /// [`KeySource`].
    ///
    /// # A key source that takes a credential with each call
    ///
    /// Some key sources have no identity of their own, because every call
    /// brings a credential
    /// ([`CredentialKeySource`](stack_kms::CredentialKeySource)). One over a
    /// `stack_auth::OidcFederationStrategy` built with
    /// `credential_per_call` is an example: a web server that works as its
    /// signed-in users has no user when it starts.
    ///
    /// For such a key source, `init` makes no request and returns the
    /// cipher. The first call on the default keyset that is awaited loads
    /// it, with the credential of that call
    /// ([`with_credential`](crate::Pending::with_credential)). A call on a
    /// keyset selected by id or by name loads that keyset only. Callers
    /// that arrive together make one load of the default keyset between
    /// them. A load that fails
    /// leaves the cipher as it was, and the next call tries again.
    ///
    /// So for such a key source, `init` does not check the credentials or
    /// the default keyset. A mistake in the configuration shows up on the
    /// first call. A program that holds a credential at startup can run
    /// the check then: await
    /// `cipher.default_keyset().keyset_id().with_credential(credential)`.
    ///
    /// # Errors
    ///
    /// [`Error::Kms`] if the default keyset cannot be loaded. A key source
    /// that takes a credential with each call loads nothing, so it does
    /// not return this error.
    pub async fn init<I>(self) -> Result<StackCipher<K>, Error>
    where
        K: KeySource<I>,
    {
        let cipher = self.build();
        // With no identity to load the default keyset as, the first call
        // that brings a credential loads it.
        if let Some(identity) = K::identity_at_init() {
            let _ = cipher.default_state(&identity).await?;
        }
        Ok(cipher)
    }
}

impl<K> StackCipherBuilder<WithKeySource<K>> {
    /// The cipher, with no keyset loaded.
    fn build(self) -> StackCipher<K> {
        let json_randomness = self.json_randomness();
        StackCipher {
            kms: self.kms.key_source,
            default: OnceLock::new(),
            loading: futures::lock::Mutex::new(()),
            keysets: Mutex::new(KeysetCache::new(self.cache_size, self.name_ttl)),
            json_randomness,
        }
    }
}

/// Tests of the credentials each `init` uses. None of them reaches the
/// network: each stops before or at the first ZeroKMS request.
///
/// Every test that reads the `CS_*` variables sets them through `temp_env`.
/// `temp_env` runs such tests one at a time and restores the variables
/// afterwards. `CS_CONFIG_PATH` names an empty temporary directory, so the
/// developer's own profile is never read.
#[cfg(test)]
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod credential_tests;
