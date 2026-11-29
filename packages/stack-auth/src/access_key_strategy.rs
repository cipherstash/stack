use cts_common::{Crn, CtsServiceDiscovery, ServiceDiscovery, WorkspaceId};

use crate::access_key::AccessKey;
use crate::access_key_refresher::AccessKeyRefresher;
use crate::auto_refresh::AutoRefresh;
use crate::token_store::{NoStore, TokenStore};
use crate::transport::{self, SharedTransport};
use crate::HttpTransport;
use crate::{
    ensure_trailing_slash, AuthError, AuthStrategy, NextRefresh, RefreshDriver, SecretToken,
    ServiceToken,
};

/// An [`AuthStrategy`] that uses a static access key to authenticate against
/// a specific workspace.
///
/// The strategy is bound to a workspace CRN at construction. The region is
/// derived from the CRN — there is no separate `region` argument — so a
/// caller can't accidentally point the strategy at one region while the
/// CRN says another.
///
/// The first call to [`get_token`](AuthStrategy::get_token) authenticates
/// with the server. Subsequent calls return the cached token until it
/// expires, at which point re-authentication happens automatically. Every
/// returned token is checked against the CRN; post-auth verification can
/// fail in two ways:
///
/// - [`AuthError::WorkspaceMismatch`] — the JWT decoded cleanly but its
///   `workspace` claim doesn't match the CRN's workspace ID.
/// - [`AuthError::InvalidToken`] — the JWT is malformed or missing the
///   `workspace` claim entirely, so verification can't run.
///
/// Either outcome is preferred over silently letting the caller operate on
/// a different workspace than they specified.
///
/// When constructed via [`AccessKeyStrategyBuilder::with_token_store`], the
/// strategy also persists tokens through an external [`TokenStore`] so that
/// short-lived strategy instances (e.g. one per Edge Function request) can
/// share a cache and avoid re-authenticating every cold start.
///
/// # Example
///
/// ```no_run
/// use stack_auth::{AccessKey, AccessKeyStrategy};
/// use cts_common::Crn;
///
/// let crn: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse().unwrap();
/// let key: AccessKey = "CSAKmyKeyId.myKeySecret".parse().unwrap();
/// let strategy = AccessKeyStrategy::new(crn, key).unwrap();
/// ```
pub struct AccessKeyStrategy<S = NoStore> {
    inner: AutoRefresh<AccessKeyRefresher, S>,
    expected_workspace: WorkspaceId,
}

impl AccessKeyStrategy {
    /// Create a new `AccessKeyStrategy` for the given workspace CRN and
    /// access key. The auth endpoint is resolved automatically via service
    /// discovery using the region encoded in the CRN.
    ///
    /// The `CS_CTS_HOST` environment variable, if set and non-empty,
    /// overrides service discovery — useful for pointing the strategy at
    /// a staging CTS or a local mock without changing the CRN.
    ///
    /// A CRN with a `service_name` component (e.g.
    /// `crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY:zerokms`) is accepted; the
    /// `service_name` is ignored. Only the region and workspace ID are
    /// load-bearing for this strategy.
    pub fn new(workspace_crn: Crn, access_key: AccessKey) -> Result<Self, AuthError> {
        Self::builder(workspace_crn, access_key).build()
    }

    /// Return a builder for configuring an `AccessKeyStrategy` before construction.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use stack_auth::{AccessKey, AccessKeyStrategy};
    /// use cts_common::Crn;
    ///
    /// let crn: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse().unwrap();
    /// let key: AccessKey = "CSAKmyKeyId.myKeySecret".parse().unwrap();
    /// let strategy = AccessKeyStrategy::builder(crn, key)
    ///     .audience("my-audience")
    ///     .build()
    ///     .unwrap();
    /// ```
    pub fn builder(workspace_crn: Crn, access_key: AccessKey) -> AccessKeyStrategyBuilder {
        AccessKeyStrategyBuilder {
            workspace_crn,
            access_key: access_key.into_secret_token(),
            audience: None,
            base_url_override: None,
            token_store: NoStore,
            transport: None,
            refresh_floor: std::time::Duration::from_secs(crate::REFRESH_FLOOR_SECS),
        }
    }
}

impl<S: TokenStore> AccessKeyStrategy<S> {
    /// Hand refreshing this strategy's token ahead of its expiry to the
    /// caller's own timer, for a host with no background task of its own,
    /// such as a WebAssembly host. See [`RefreshDriver`] for the contract,
    /// and [`next_refresh`](Self::next_refresh) and
    /// [`refresh_now`](Self::refresh_now) for the two calls a driver makes.
    ///
    /// A native strategy refreshes ahead from a Tokio task of its own, and
    /// needs no driver.
    pub fn drive_refresh(&self) -> RefreshDriver {
        self.inner.drive_refresh()
    }

    /// When the token's next refresh ahead of its expiry is due, by the
    /// rule in [`RefreshSchedule`](crate::RefreshSchedule): idle until a
    /// call uses the token, and later after a failed refresh.
    pub async fn next_refresh(&self) -> NextRefresh {
        self.inner.next_refresh().await
    }

    /// Refresh the token now. A refresh already in flight is not repeated.
    /// Returns this attempt's error, which a caller of `get_token` does not
    /// see while the cached token still works; the next attempt then backs
    /// off.
    pub async fn refresh_now(&self) -> Result<(), AuthError> {
        self.inner.refresh_now().await.map_err(AuthError::from)
    }
}

impl<S: TokenStore> AuthStrategy for &AccessKeyStrategy<S> {
    async fn get_token(self) -> Result<ServiceToken, AuthError> {
        self.inner
            .get_token()
            .await?
            .verify_workspace(self.expected_workspace)
    }
}

/// Builder for [`AccessKeyStrategy`].
///
/// Created via [`AccessKeyStrategy::builder`].
pub struct AccessKeyStrategyBuilder<S = NoStore> {
    workspace_crn: Crn,
    access_key: SecretToken,
    audience: Option<String>,
    base_url_override: Option<url::Url>,
    token_store: S,
    transport: Option<SharedTransport>,
    refresh_floor: std::time::Duration,
}

impl<S> AccessKeyStrategyBuilder<S> {
    /// Set the refresh floor: once the token has less than `floor` left,
    /// the call that gets it refreshes it first. So the call does not get
    /// back a token that may expire before the request using it is sent.
    /// Defaults to [`REFRESH_FLOOR_SECS`](crate::REFRESH_FLOOR_SECS), 30
    /// seconds.
    ///
    /// Above the floor, a call gets the token at once while the background
    /// task refreshes it. Below it, the call refreshes the token itself, or
    /// waits for the refresh already running.
    ///
    /// The floor is whole seconds, rounded up. Zero turns it off: a call
    /// never waits while its token still works. A floor longer than the
    /// 90-second refresh window acts as the window.
    ///
    /// For short-lived tokens, keep the floor at or below half the token's
    /// lifetime. The background refresh of a short-lived token is due half
    /// way through its life, so with a larger floor calls start waiting
    /// before it runs. Raise the floor if the requests that use a token can
    /// take longer than 30 seconds to reach the server.
    pub fn refresh_floor(mut self, floor: std::time::Duration) -> Self {
        self.refresh_floor = floor;
        self
    }

    /// Send this strategy's requests through `transport` instead of the
    /// bundled `reqwest` client.
    ///
    /// Without the `http` feature there is no bundled client, so this is
    /// required; with it, this is how a host with its own HTTP stack (or a
    /// test with a stub) takes over the wire without changing anything else
    /// about the strategy.
    pub fn transport(mut self, transport: impl HttpTransport) -> Self {
        self.transport = Some(transport::share(transport));
        self
    }

    /// [`transport`](Self::transport), for a caller that may or may not
    /// have one — the auto strategy hands its own through.
    pub(crate) fn maybe_transport(mut self, transport: Option<SharedTransport>) -> Self {
        self.transport = transport;
        self
    }
    /// Set the audience for token requests.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Override the CTS base URL resolved for this strategy.
    ///
    /// Takes precedence over both the `CS_CTS_HOST` environment variable and
    /// region-derived service discovery. Use it to point a single strategy
    /// instance at a specific CTS host — e.g. a self-hosted CTS, or a local
    /// mock auth server in development — without relying on the process-wide
    /// `CS_CTS_HOST`, which would redirect every other CTS client sharing the
    /// process.
    pub fn base_url(mut self, url: url::Url) -> Self {
        self.base_url_override = Some(url);
        self
    }

    /// Wire an external [`TokenStore`] into the strategy.
    ///
    /// On every call to [`get_token`](AuthStrategy::get_token), if no token is
    /// cached in memory, the store is consulted before falling back to
    /// re-authenticating with the access key. After every successful refresh
    /// or initial auth, the new token is written back to the store. Use this
    /// from short-lived strategy instances (Edge Functions, Workers, proxy
    /// worker pools) to share a service-token cache across processes.
    ///
    /// Returns a new builder with the store type erased into the chain — see
    /// [`InMemoryTokenStore`](crate::InMemoryTokenStore) and
    /// [`TokenStoreFn`](crate::TokenStoreFn) for ready-made
    /// implementations.
    pub fn with_token_store<T: TokenStore>(self, store: T) -> AccessKeyStrategyBuilder<T> {
        AccessKeyStrategyBuilder {
            workspace_crn: self.workspace_crn,
            access_key: self.access_key,
            audience: self.audience,
            base_url_override: self.base_url_override,
            token_store: store,
            transport: self.transport,
            refresh_floor: self.refresh_floor,
        }
    }
}

impl<S: TokenStore> AccessKeyStrategyBuilder<S> {
    /// Build the [`AccessKeyStrategy`].
    ///
    /// Resolves the base URL in priority order: an explicit [`base_url`]
    /// override, then the `CS_CTS_HOST` environment variable, then service
    /// discovery using the CRN's region.
    ///
    /// [`base_url`]: Self::base_url
    pub fn build(self) -> Result<AccessKeyStrategy<S>, AuthError> {
        let expected_workspace = self.workspace_crn.workspace_id;
        let region = self.workspace_crn.region;
        let base_url = match self.base_url_override {
            Some(url) => url,
            None => {
                crate::cts_base_url_from_env()?.unwrap_or(CtsServiceDiscovery::endpoint(region)?)
            }
        };
        let refresher = AccessKeyRefresher::new(
            self.access_key,
            ensure_trailing_slash(base_url),
            self.audience,
            transport::resolve(self.transport)?,
        );
        let inner = AutoRefresh::with_store(refresher, self.token_store);
        inner.set_refresh_floor(self.refresh_floor);
        Ok(AccessKeyStrategy {
            inner,
            expected_workspace,
        })
    }
}

#[cfg(test)]
#[cfg(feature = "http")]
mod workspace_verification_tests {
    use super::*;
    use crate::test_support::{crn_with_workspace, jwt_with_workspace};
    use mocktail::prelude::*;
    use std::time::UNIX_EPOCH;

    async fn start_mock_server_returning_jwt(workspace: &str) -> MockServer {
        let mut mocks = MockSet::new();
        let jwt = jwt_with_workspace(workspace);
        mocks.mock(move |when, then| {
            when.post().path("/api/authorise");
            then.json(serde_json::json!({
                "accessToken": jwt,
                "expiry": 3600,
            }));
        });
        let server = MockServer::new_http("access-key-strategy-workspace-test").with_mocks(mocks);
        #[allow(clippy::expect_used)]
        server.start().await.expect("mock server start");
        server
    }

    fn test_access_key() -> AccessKey {
        "CSAKtestKeyId.testKeySecret"
            .parse()
            .expect("test access key parses")
    }

    /// Happy path — JWT workspace matches the CRN: `get_token()` returns
    /// the token cleanly.
    #[tokio::test]
    async fn returns_token_when_workspace_matches() {
        const WS: &str = "ZVATKW3VHMFG27DY";
        let server = start_mock_server_returning_jwt(WS).await;
        let crn = crn_with_workspace(WS);

        let strategy = AccessKeyStrategy::builder(crn, test_access_key())
            .base_url(server.url(""))
            .build()
            .expect("builder");

        let token = (&strategy).get_token().await.expect("get_token");
        assert_eq!(
            token.workspace_id().expect("workspace_id").as_str(),
            WS,
            "happy-path token should carry the expected workspace",
        );
    }

    /// Mismatch — JWT workspace differs from the CRN's: `get_token()`
    /// returns `AuthError::WorkspaceMismatch` rather than the token.
    #[tokio::test]
    async fn errors_when_token_workspace_differs_from_crn() {
        const TOKEN_WS: &str = "AAAAAAAAAAAAAAAA";
        const CRN_WS: &str = "ZVATKW3VHMFG27DY";
        let server = start_mock_server_returning_jwt(TOKEN_WS).await;
        let crn = crn_with_workspace(CRN_WS);

        let strategy = AccessKeyStrategy::builder(crn, test_access_key())
            .base_url(server.url(""))
            .build()
            .expect("builder");

        let err = (&strategy)
            .get_token()
            .await
            .expect_err("expected mismatch");
        match err {
            AuthError::WorkspaceMismatch(crate::error::WorkspaceMismatch {
                expected_workspace,
                token_workspace,
            }) => {
                assert_eq!(expected_workspace.as_str(), CRN_WS);
                assert_eq!(token_workspace.as_str(), TOKEN_WS);
            }
            other => panic!("expected WorkspaceMismatch, got {other:?}"),
        }
        assert_eq!(
            AuthError::WorkspaceMismatch(crate::error::WorkspaceMismatch {
                expected_workspace: CRN_WS.parse().unwrap(),
                token_workspace: TOKEN_WS.parse().unwrap(),
            })
            .error_code(),
            "WORKSPACE_MISMATCH",
        );
    }

    /// A CRN carrying a `service_name` component is accepted; the
    /// `service_name` is ignored. The strategy uses only the region (for
    /// service discovery) and the workspace ID (for token verification).
    /// Pinned as a test rather than left to implementation drift so that a
    /// future contributor doesn't tighten the constructor into rejecting
    /// these CRNs without realising the docstring already promises
    /// acceptance.
    #[tokio::test]
    async fn accepts_crn_with_service_name() {
        const WS: &str = "ZVATKW3VHMFG27DY";
        let server = start_mock_server_returning_jwt(WS).await;
        let crn: Crn = format!("crn:ap-southeast-2.aws:{WS}:zerokms")
            .parse()
            .expect("CRN with service_name parses");

        let strategy = AccessKeyStrategy::builder(crn, test_access_key())
            .base_url(server.url(""))
            .build()
            .expect("CRN with service_name should construct a strategy");

        let token = (&strategy).get_token().await.expect("get_token");
        assert_eq!(
            token.workspace_id().expect("workspace_id").as_str(),
            WS,
            "service_name is ignored — verification still uses the workspace ID",
        );
    }

    /// A pre-populated [`TokenStore`] returning a token for a *different*
    /// workspace must still be rejected by the strategy's wrapper. This
    /// is the cross-feature interaction the CRN parity work is designed
    /// to protect — a shared cookie / KV cache between strategies bound
    /// to different workspaces must never let a load from the store
    /// bypass workspace verification.
    ///
    /// Drives the assertion without any HTTP traffic: a 500-returning
    /// mock fails the test loudly if the strategy ever reaches the
    /// authorise endpoint instead of trusting the store.
    #[tokio::test]
    async fn rejects_stored_token_for_different_workspace() {
        const TOKEN_WS: &str = "AAAAAAAAAAAAAAAA";
        const CRN_WS: &str = "ZVATKW3VHMFG27DY";

        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/api/authorise");
            then.internal_server_error()
                .json(serde_json::json!({"error": "store must satisfy the request"}));
        });
        let server =
            MockServer::new_http("access-key-strategy-store-mismatch-test").with_mocks(mocks);
        #[allow(clippy::expect_used)]
        server.start().await.expect("mock server start");

        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        let stored = crate::Token {
            access_token: crate::SecretToken::new(jwt_with_workspace(TOKEN_WS)),
            token_type: "Bearer".to_string(),
            expires_at: now + 3600,
            refresh_token: None,
            region: None,
            client_id: None,
            device_instance_id: None,
            federated_from: None,
        };
        let store = std::sync::Arc::new(crate::InMemoryTokenStore::new());
        store.save(&stored).await;

        let strategy = AccessKeyStrategy::builder(crn_with_workspace(CRN_WS), test_access_key())
            .base_url(server.url(""))
            .with_token_store(std::sync::Arc::clone(&store))
            .build()
            .expect("builder");

        let err = (&strategy)
            .get_token()
            .await
            .expect_err("expected mismatch from stored token");
        assert!(
            matches!(err, AuthError::WorkspaceMismatch { .. }),
            "expected WorkspaceMismatch, got {err:?}",
        );
    }

    /// Regression guard — the workspace check runs on *every* `get_token()`
    /// call, not only on the call that triggers initial authentication.
    /// A future optimisation that cached the "verified" result, or that
    /// stashed the token into a field bypassing the wrapper, would let a
    /// mismatched token slide through on the second call. Verified by
    /// calling `get_token()` twice against the same mock and asserting
    /// both fail with `WorkspaceMismatch`.
    #[tokio::test]
    async fn errors_on_each_subsequent_get_token_call() {
        const TOKEN_WS: &str = "AAAAAAAAAAAAAAAA";
        const CRN_WS: &str = "ZVATKW3VHMFG27DY";
        let server = start_mock_server_returning_jwt(TOKEN_WS).await;
        let crn = crn_with_workspace(CRN_WS);

        let strategy = AccessKeyStrategy::builder(crn, test_access_key())
            .base_url(server.url(""))
            .build()
            .expect("builder");

        for call in 1..=2 {
            let result = (&strategy).get_token().await;
            let err = match result {
                Ok(_) => panic!("call {call}: expected Err, got Ok"),
                Err(e) => e,
            };
            assert!(
                matches!(err, AuthError::WorkspaceMismatch { .. }),
                "call {call}: expected WorkspaceMismatch, got {err:?}",
            );
        }
    }
}

/// The calls a host with no background task makes to refresh ahead of
/// expiry.
#[cfg(test)]
#[cfg(feature = "http")]
mod host_refresh_tests {
    use super::*;
    use crate::test_support::{crn_with_workspace, jwt_with_workspace};
    use mocktail::prelude::*;

    const WS: &str = "ZVATKW3VHMFG27DY";

    /// An auth server that issues an hour-long token, or refuses with a
    /// server fault.
    async fn server(issues: bool) -> MockServer {
        let mut mocks = MockSet::new();
        let jwt = jwt_with_workspace(WS);
        mocks.mock(move |when, then| {
            when.post().path("/api/authorise");
            if issues {
                then.json(serde_json::json!({ "accessToken": jwt, "expiry": now() + 3_600 }));
            } else {
                then.internal_server_error();
            }
        });
        let server = MockServer::new_http("access-key-host-refresh").with_mocks(mocks);
        #[allow(clippy::expect_used)]
        server.start().await.expect("mock server start");
        server
    }

    fn strategy(server: &MockServer) -> AccessKeyStrategy {
        #[allow(clippy::expect_used)]
        AccessKeyStrategy::builder(
            crn_with_workspace(WS),
            "CSAKtestKeyId.testKeySecret".parse().expect("access key"),
        )
        .base_url(server.url(""))
        .build()
        .expect("builder")
    }

    /// The builder's refresh floor reaches the engine: the default, a
    /// configured one, and one longer than the refresh window, bounded.
    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn the_builder_sets_the_refresh_floor() {
        let server = server(true).await;
        let build = |floor: Option<u64>| {
            let mut builder = AccessKeyStrategy::builder(
                crn_with_workspace(WS),
                "CSAKtestKeyId.testKeySecret".parse().expect("access key"),
            )
            .base_url(server.url(""));
            if let Some(secs) = floor {
                builder = builder.refresh_floor(std::time::Duration::from_secs(secs));
            }
            builder.build().expect("builder")
        };
        assert_eq!(build(None).inner.refresh_floor(), crate::REFRESH_FLOOR_SECS);
        assert_eq!(build(Some(45)).inner.refresh_floor(), 45);
        assert_eq!(build(Some(600)).inner.refresh_floor(), 90);
    }

    fn now() -> u64 {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn a_used_tokens_refresh_is_due_ahead_of_its_expiry() {
        let server = server(true).await;
        let strategy = strategy(&server);
        assert_eq!(
            strategy.next_refresh().await,
            NextRefresh::Idle,
            "no token yet"
        );

        // The first call exchanges, which is a refresh attempt; the second
        // uses the token.
        let _ = (&strategy).get_token().await.expect("get_token");
        assert_eq!(
            strategy.next_refresh().await,
            NextRefresh::Idle,
            "not used since"
        );
        let _ = (&strategy).get_token().await.expect("get_token");
        let NextRefresh::At(at) = strategy.next_refresh().await else {
            panic!("a used token has a refresh due");
        };
        let now = now();
        assert!(
            at > now + 3_000 && at < now + 3_600,
            "due {} s from now, not ahead of an hour-long token's expiry",
            at.saturating_sub(now)
        );
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn refresh_now_exchanges_and_reports_a_failure() {
        let ok = server(true).await;
        strategy(&ok)
            .refresh_now()
            .await
            .expect("an exchange that succeeds");

        let refusing = server(false).await;
        let strategy = strategy(&refusing);
        let err = strategy.refresh_now().await.expect_err("a server fault");
        assert!(matches!(err, AuthError::Server(_)), "{err:?}");
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn a_host_driver_is_attached_while_it_lives() {
        let server = server(true).await;
        let strategy = strategy(&server);
        let driver = strategy.drive_refresh();
        assert_eq!(strategy.inner.drivers_attached(), 1);
        drop(driver);
        assert_eq!(strategy.inner.drivers_attached(), 0);
    }
}
