use std::sync::Arc;

use cts_common::{Crn, CtsServiceDiscovery, Region, ServiceDiscovery, WorkspaceId};
use tracing::warn;

use stack_profile::ProfileStore;

use crate::auto_refresh::AutoRefresh;
use crate::device_session_refresher::{ensure_workspace, DeviceSessionRefresher};
use crate::token_verifier::{self, TokenVerifier};
use crate::transport::{self, SharedTransport};
use crate::{ensure_trailing_slash, AuthError, AuthStrategy, HttpTransport, ServiceToken, Token};

/// An [`AuthStrategy`] that renews a CTS session minted by an interactive
/// OAuth login (the device-code flow), using its OAuth refresh token.
///
/// This *renews* an existing CTS session — it cannot federate a raw
/// third-party JWT. For that, see [`OidcFederationStrategy`](crate::OidcFederationStrategy).
///
/// # Construction
///
/// Use [`DeviceSessionStrategy::with_token`] with a token obtained from a device code flow
/// (or any other OAuth flow) for in-memory caching only. Use
/// [`DeviceSessionStrategy::with_profile`] to load a token from disk and persist
/// refreshed tokens back to the store.
///
/// # Example
///
/// ```no_run
/// use stack_auth::{DeviceSessionStrategy, Token};
/// use cts_common::Region;
///
/// # fn run(token: Token) -> Result<(), Box<dyn std::error::Error>> {
/// let region = Region::aws("ap-southeast-2")?;
/// let strategy = DeviceSessionStrategy::with_token(region, "my-client-id", token).build()?;
/// # Ok(())
/// # }
/// ```
pub struct DeviceSessionStrategy {
    crn: Option<Crn>,
    /// When set, every token is checked against this workspace.
    expected_workspace: Option<WorkspaceId>,
    verifier: Option<Arc<TokenVerifier>>,
    inner: AutoRefresh<DeviceSessionRefresher>,
}

impl DeviceSessionStrategy {
    /// Return a builder for configuring a `DeviceSessionStrategy` from a token.
    ///
    /// The token's `region` and `client_id` fields are set before caching.
    /// No token store is used — tokens are not persisted to disk.
    pub fn with_token(
        region: Region,
        client_id: impl Into<String>,
        token: Token,
    ) -> DeviceSessionStrategyBuilder {
        DeviceSessionStrategyBuilder {
            source: OAuthTokenSource::Token {
                region,
                client_id: client_id.into(),
                token,
            },
            base_url_override: None,
            transport: None,
            expected_workspace: None,
            expected_region: None,
            verifier: None,
            verify_tokens: true,
        }
    }

    /// Return a builder for configuring a `DeviceSessionStrategy` from a profile store.
    ///
    /// The token is loaded from the store when [`DeviceSessionStrategyBuilder::build`] is called.
    /// The builder allows further configuration (e.g. overriding the base URL) before building.
    ///
    /// The token must have `region` and `client_id` set (as saved by
    /// `DeviceCodeStrategy` (native, with the `http` feature) or a prior
    /// `DeviceSessionStrategy`). The store is used for persisting refreshed tokens.
    pub fn with_profile(store: ProfileStore) -> DeviceSessionStrategyBuilder {
        DeviceSessionStrategyBuilder {
            source: OAuthTokenSource::Store(store),
            base_url_override: None,
            transport: None,
            expected_workspace: None,
            expected_region: None,
            verifier: None,
            verify_tokens: true,
        }
    }

    /// Build from a workspace-scoped profile store. WASI hosts use this
    /// after taking the sibling auth.json lock; the store is read when
    /// `build` runs, so a sibling process's completed rotation is observed.
    /// On wasm32 the host must hold that lock through `get_token`, including
    /// the save, because WASI preview 1 has no file locking.
    pub fn with_workspace_store(store: ProfileStore) -> DeviceSessionStrategyBuilder {
        DeviceSessionStrategyBuilder {
            source: OAuthTokenSource::WorkspaceStore(store),
            base_url_override: None,
            transport: None,
            expected_workspace: None,
            expected_region: None,
            verifier: None,
            verify_tokens: true,
        }
    }

    /// Return the workspace CRN, if one was extracted from the token at build time.
    pub fn workspace_crn(&self) -> Option<&Crn> {
        self.crn.as_ref()
    }
}

impl AuthStrategy for &DeviceSessionStrategy {
    async fn get_token(self) -> Result<ServiceToken, AuthError> {
        let token = self.inner.get_token().await?;
        let token =
            token_verifier::verify_cached(self.verifier.as_deref(), &self.inner, token).await?;
        match self.expected_workspace {
            Some(expected) => token.verify_workspace(expected),
            None => Ok(token),
        }
    }
}

/// Where the initial OAuth token comes from.
enum OAuthTokenSource {
    /// A token provided directly (in-memory only, no store).
    Token {
        region: Region,
        client_id: String,
        token: Token,
    },
    /// A token loaded from a persistent store.
    Store(ProfileStore),
    WorkspaceStore(ProfileStore),
}

/// Builder for [`DeviceSessionStrategy`].
///
/// Created via [`DeviceSessionStrategy::with_token`] or [`DeviceSessionStrategy::with_profile`].
pub struct DeviceSessionStrategyBuilder {
    source: OAuthTokenSource,
    base_url_override: Option<url::Url>,
    transport: Option<SharedTransport>,
    expected_workspace: Option<WorkspaceId>,
    /// The region of the CRN passed to
    /// [`workspace_crn`](DeviceSessionStrategyBuilder::workspace_crn), if any.
    expected_region: Option<Region>,
    /// The verifier passed to
    /// [`verifier`](DeviceSessionStrategyBuilder::verifier), if any.
    verifier: Option<Arc<TokenVerifier>>,
    verify_tokens: bool,
}

impl DeviceSessionStrategyBuilder {
    /// Hand tokens out without verifying them.
    ///
    /// By default every token is checked before
    /// [`get_token`](AuthStrategy::get_token) returns it, against the CTS that
    /// serves the session's region.
    ///
    /// The token must be signed with RS256 by a key that issuer publishes at
    /// `<issuer>/.well-known/jwks.json`, name that issuer as `iss`, and be
    /// within its `exp` and, when it has one, its `nbf` (60 seconds of clock
    /// skew allowed on each). A token that fails is refused with
    /// [`AuthError::InvalidToken`].
    ///
    /// Every token must also be for the expected workspace, checked on the
    /// `workspace` claim the issuer signed, or it is refused with
    /// [`AuthError::WorkspaceMismatch`]. The expected workspace is the one
    /// named by [`workspace_crn`](Self::workspace_crn) or, without one, the
    /// workspace of the session the strategy starts from, so a refresh cannot
    /// move the strategy to another workspace. A session whose workspace
    /// cannot be read fails [`build`](Self::build).
    ///
    /// The issuer is the CTS for the region of the CRN given to
    /// [`workspace_crn`](Self::workspace_crn) when there is one (for
    /// [`with_token`](DeviceSessionStrategy::with_token), the region passed
    /// to it), otherwise the region saved with the session. It is never taken
    /// from [`base_url`](Self::base_url), `CS_CTS_HOST` or the saved token's
    /// own `iss`, so redirecting where tokens are requested does not change
    /// which tokens are accepted.
    ///
    /// # Security
    ///
    /// With verification off the strategy trusts whatever the auth URL
    /// returned. Whoever controls that URL, or the token store, can hand the
    /// client a token that sends its key requests to a ZeroKMS of their
    /// choosing. Skip verification only for a CTS that is not the region's own
    /// and that you control, such as a local mock: its tokens name another
    /// issuer, so they are otherwise refused.
    pub fn skip_token_verification(mut self) -> Self {
        self.verify_tokens = false;
        self
    }

    /// The auto strategy's verification setting, handed through: on unless it
    /// was told to [`skip_token_verification`](Self::skip_token_verification).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn verify_tokens_if(mut self, verify_tokens: bool) -> Self {
        self.verify_tokens = verify_tokens;
        self
    }

    /// Pin the strategy to the workspace named by `crn`.
    ///
    /// Every token returned by `get_token` is checked against the CRN's
    /// workspace, failing with [`AuthError::WorkspaceMismatch`] if it belongs
    /// to another one — as [`AccessKeyStrategy`](crate::AccessKeyStrategy)
    /// does. Only the workspace ID is compared, not the region. A saved
    /// session is verified against the CTS for the CRN's region rather than
    /// the region saved with it.
    ///
    /// For a strategy built with [`with_profile`](DeviceSessionStrategy::with_profile),
    /// the token is also loaded from that workspace's directory rather than
    /// from the store's *current* workspace, so a CLI user who has switched
    /// workspaces does not change which one this process uses. The other
    /// sources are already a specific workspace's, so the pin only verifies.
    pub fn workspace_crn(mut self, crn: &Crn) -> Self {
        self.expected_workspace = Some(crn.workspace_id);
        self.expected_region = Some(crn.region);
        self
    }

    /// Verify with `verifier`, and pin the strategy to its workspace as
    /// [`workspace_crn`](Self::workspace_crn) does.
    ///
    /// A host that builds a strategy for each refresh passes the verifier it
    /// checks saved sessions with, so the signing keys are not fetched again.
    /// The keys are fetched over the verifier's own transport. With
    /// [`skip_token_verification`](Self::skip_token_verification) only the pin
    /// applies.
    pub fn verifier(mut self, verifier: &DeviceSessionVerifier) -> Self {
        self.verifier = Some(Arc::clone(&verifier.verifier));
        self.workspace_crn(&verifier.crn)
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
    /// have one — the auto strategy hands its own through. Native-only,
    /// because on wasm32 the auto strategy has no profile to detect from.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn maybe_transport(mut self, transport: Option<SharedTransport>) -> Self {
        self.transport = transport;
        self
    }
    /// Override the CTS base URL resolved for this strategy.
    ///
    /// Takes precedence over both the `CS_CTS_HOST` environment variable and
    /// the token issuer / region-derived service discovery. Use it to point a
    /// single strategy instance at a specific CTS host — e.g. a self-hosted
    /// CTS, or a local mock auth server in development — without relying on the
    /// process-wide `CS_CTS_HOST`, which would redirect every other CTS client
    /// sharing the process.
    ///
    /// This does not change which tokens are accepted: they are still verified
    /// against the CTS for the session's region. Tokens from any other CTS are
    /// refused unless the builder is told to
    /// [`skip_token_verification`](Self::skip_token_verification).
    pub fn base_url(mut self, url: url::Url) -> Self {
        self.base_url_override = Some(url);
        self
    }

    /// Build the [`DeviceSessionStrategy`].
    ///
    /// Resolves the base URL in priority order: an explicit [`base_url`]
    /// override, then the `CS_CTS_HOST` environment variable, then the token
    /// issuer.
    ///
    /// [`base_url`]: Self::base_url
    pub fn build(self) -> Result<DeviceSessionStrategy, AuthError> {
        let Self {
            source,
            base_url_override,
            transport,
            expected_workspace,
            expected_region,
            verifier,
            verify_tokens,
        } = self;
        let verification = match verifier {
            _ if !verify_tokens => Verification::Skipped,
            Some(verifier) => Verification::With(verifier),
            None => Verification::New,
        };
        match source {
            OAuthTokenSource::Token {
                region,
                client_id,
                token,
            } => Self::build_from_token(
                region,
                client_id,
                token,
                base_url_override,
                transport,
                expected_workspace,
                verification,
            ),
            OAuthTokenSource::Store(store) => {
                let ws_store = match expected_workspace {
                    Some(ws) => store.workspace_store(ws.as_str())?,
                    None => store.current_workspace_store()?,
                };
                Self::build_from_workspace_store(
                    ws_store,
                    base_url_override,
                    transport,
                    expected_workspace,
                    expected_region,
                    verification,
                )
            }
            OAuthTokenSource::WorkspaceStore(store) => Self::build_from_workspace_store(
                store,
                base_url_override,
                transport,
                expected_workspace,
                expected_region,
                verification,
            ),
        }
    }

    /// Build from a token supplied directly (in-memory only, no store).
    fn build_from_token(
        region: Region,
        client_id: String,
        mut token: Token,
        base_url_override: Option<url::Url>,
        transport: Option<SharedTransport>,
        expected_workspace: Option<WorkspaceId>,
        verification: Verification,
    ) -> Result<DeviceSessionStrategy, AuthError> {
        let transport = transport::resolve(transport)?;
        let verifier = verification.verifier(|| Ok(region), &transport)?;
        let base_url = match base_url_override {
            Some(url) => url,
            None => {
                crate::cts_base_url_from_env()?.unwrap_or(CtsServiceDiscovery::endpoint(region)?)
            }
        };
        // Derive CRN from the explicit region parameter and the token's
        // workspace claim. We can't use token.workspace_crn() here
        // because set_region() hasn't been called on the token yet.
        let crn = token
            .workspace_id()
            .map(|ws| Crn::new(region, ws))
            .map_err(|e| {
                warn!("Could not extract workspace CRN from token: {e}");
                e
            })
            .ok();
        ensure_workspace(&token, expected_workspace)?;
        let expected_workspace = session_pin(&token, expected_workspace, verifier.is_some())?;
        let region_id = region.identifier();
        let device_instance_id = token.device_instance_id().map(String::from);
        token.set_region(&region_id);
        token.set_client_id(&client_id);
        let refresher = DeviceSessionRefresher::new(
            None,
            ensure_trailing_slash(base_url),
            &client_id,
            &region_id,
            device_instance_id,
            transport.transport,
        )
        .pinned_to(expected_workspace)
        .verified_by(verifier.clone());
        if verifier.is_some() {
            token.expires_at = token.expires_at_or_jwt_exp();
        }
        Ok(DeviceSessionStrategy {
            crn,
            expected_workspace,
            verifier,
            inner: AutoRefresh::with_token(refresher, token),
        })
    }

    /// Build from a token persisted in a [`ProfileStore`].
    fn build_from_workspace_store(
        ws_store: ProfileStore,
        base_url_override: Option<url::Url>,
        transport: Option<SharedTransport>,
        expected_workspace: Option<WorkspaceId>,
        expected_region: Option<Region>,
        verification: Verification,
    ) -> Result<DeviceSessionStrategy, AuthError> {
        let transport = transport::resolve(transport)?;
        let mut token: Token = ws_store.load_profile()?;
        // Before `AutoRefresh` can see it: refreshing another workspace's
        // session would consume that session's refresh credential.
        ensure_workspace(&token, expected_workspace)?;
        let expected_workspace = session_pin(&token, expected_workspace, verification.is_on())?;

        let region_str = token
            .region()
            .ok_or(AuthError::NotAuthenticated(crate::error::NotAuthenticated))?
            .to_string();
        let client_id = token
            .client_id()
            .ok_or(AuthError::NotAuthenticated(crate::error::NotAuthenticated))?
            .to_string();
        let crn = token
            .workspace_crn()
            .map_err(|e| {
                warn!("Could not extract workspace CRN from token: {e}");
                e
            })
            .ok();
        let device_instance_id = token.device_instance_id().map(String::from);
        // The CRN's region when the caller gave one, else the region saved
        // with the session; never the token's `iss`, which is exactly what is
        // being checked. A store the caller does not control cannot then
        // choose the issuer when a CRN pins the workspace.
        let verifier = verification.verifier(
            || match expected_region {
                Some(region) => Ok(region),
                None => Ok(Region::new(&region_str)?),
            },
            &transport,
        )?;
        // Before `AutoRefresh` can see it: another CTS, such as another
        // region's, would rotate the session's refresh credential for a token
        // the verifier then refuses.
        if let Some(verifier) = &verifier {
            if !verifier.is_issuer_of(&token)? {
                return Err(AuthError::InvalidToken(crate::error::InvalidToken(
                    "the saved session is not from the CTS for the workspace's region; \
                     check the region in the workspace CRN, or log in again"
                        .to_string(),
                )));
            }
        }

        let base_url = match base_url_override {
            Some(url) => url,
            None => crate::cts_base_url_from_env()?.unwrap_or(token.issuer()?),
        };

        let refresher = DeviceSessionRefresher::new(
            Some(ws_store),
            ensure_trailing_slash(base_url),
            &client_id,
            &region_str,
            device_instance_id,
            transport.transport,
        )
        .pinned_to(expected_workspace)
        .verified_by(verifier.clone());
        if verifier.is_some() {
            token.expires_at = token.expires_at_or_jwt_exp();
        }
        Ok(DeviceSessionStrategy {
            crn,
            expected_workspace,
            verifier,
            inner: AutoRefresh::with_token(refresher, token),
        })
    }
}

/// How a strategy being built verifies its tokens.
enum Verification {
    Skipped,
    /// With a verifier of the strategy's own.
    New,
    With(Arc<TokenVerifier>),
}

impl Verification {
    fn is_on(&self) -> bool {
        !matches!(self, Self::Skipped)
    }

    /// The verifier, trusting the CTS for `region` if it is a new one.
    fn verifier(
        self,
        region: impl FnOnce() -> Result<Region, AuthError>,
        transport: &transport::Resolved,
    ) -> Result<Option<Arc<TokenVerifier>>, AuthError> {
        match self {
            Self::With(verifier) => Ok(Some(verifier)),
            Self::New => Ok(token_verifier::resolve(true, region, None, transport)?.map(Arc::new)),
            Self::Skipped => Ok(None),
        }
    }
}

/// Verifies saved device sessions without refreshing them.
///
/// [`DeviceSessionStrategy`] verifies the tokens it hands out, but also
/// refreshes them. A host that reads a saved session itself, because it
/// refreshes only while holding a lock shared with other processes, uses this
/// to check what it read. The checks are the ones the strategy makes; see
/// [`DeviceSessionStrategyBuilder::skip_token_verification`].
///
/// Keep one for as long as sessions of its workspace are read, and give it to
/// [`DeviceSessionStrategyBuilder::verifier`] when one needs refreshing: it
/// caches the issuer's signing keys, limits how often they are fetched, and
/// remembers the tokens that verified.
#[derive(Clone)]
pub struct DeviceSessionVerifier {
    verifier: Arc<TokenVerifier>,
    crn: Crn,
}

impl DeviceSessionVerifier {
    /// A verifier for sessions of the workspace `crn` names, trusting the CTS
    /// for its region. The signing keys are fetched over `transport`.
    ///
    /// # Errors
    ///
    /// Fails when the region has no known CTS.
    pub fn new(crn: Crn, transport: impl HttpTransport) -> Result<Self, AuthError> {
        let issuer = CtsServiceDiscovery::endpoint(crn.region)?;
        let verifier = TokenVerifier::new(
            issuer,
            None,
            transport::share(transport),
            crate::clock::system_clock(),
        )?;
        Ok(Self {
            verifier: Arc::new(verifier),
            crn,
        })
    }

    /// The workspace and region sessions are verified for.
    pub fn crn(&self) -> &Crn {
        &self.crn
    }

    /// Whether `session` needs refreshing before it can verify.
    ///
    /// Like [`Token::is_expired`], but it also counts the access token's own
    /// `exp`, which [`verify`](Self::verify) goes by. With this machine's clock
    /// ahead of the issuer's, that passes first.
    pub fn is_expired(&self, session: &Token) -> bool {
        crate::token::is_expired_at(
            session.expires_at_or_jwt_exp(),
            crate::token::now_unix_secs(),
        )
    }

    /// `session`'s access token, if it verifies.
    ///
    /// # Errors
    ///
    /// - [`AuthError::InvalidToken`]: the token was not issued by the trusted
    ///   CTS, or is outside its `exp` or `nbf`.
    /// - [`AuthError::WorkspaceMismatch`]: the token is genuine but for another
    ///   workspace.
    /// - [`AuthError::Request`] or [`AuthError::Server`]: the signing keys could
    ///   not be fetched. This says nothing about the token, and can be retried.
    pub async fn verify(&self, session: &Token) -> Result<ServiceToken, AuthError> {
        let token = ServiceToken::new(session.access_token().clone());
        self.verifier
            .verify(token)
            .await?
            .verify_workspace(self.crn.workspace_id)
    }
}

/// The workspace every token must be for: `expected` when the caller pinned
/// one, else — with verification on — the workspace of the session the
/// strategy starts from, so a refresh cannot move it to another workspace.
///
/// The pin comes from the session's own `workspace` claim, so it holds the
/// strategy to the workspace it started in; it cannot tell a genuine session
/// from one written into the store by someone else (pin a CRN with
/// [`workspace_crn`](DeviceSessionStrategyBuilder::workspace_crn) for that).
/// A session whose workspace cannot be read is refused here rather than left
/// unpinned. Without verification the session is not pinned unless the
/// caller asked.
fn session_pin(
    token: &Token,
    expected: Option<WorkspaceId>,
    verify_tokens: bool,
) -> Result<Option<WorkspaceId>, AuthError> {
    match expected {
        Some(workspace) => Ok(Some(workspace)),
        None if verify_tokens => token.workspace_id().map(Some),
        None => Ok(None),
    }
}

// Every test here builds a strategy with no transport of its own, which
// needs the bundled one.
#[cfg(test)]
#[cfg(feature = "http")]
mod tests {
    use super::*;
    use crate::test_support::{claims_with_workspace, jwt_token, raw_token};

    fn base_url() -> url::Url {
        "https://cts.example.com".parse().expect("valid url")
    }

    #[test]
    fn build_from_token_derives_crn_from_the_jwt_workspace_claim() {
        let region = Region::aws("ap-southeast-2").expect("valid region");
        let token = jwt_token(claims_with_workspace("7366ITCXSAPCH5TN"));

        let strategy = DeviceSessionStrategy::with_token(region, "my-client", token)
            .base_url(base_url())
            .build()
            .expect("build should succeed for a valid token");

        let crn = strategy
            .workspace_crn()
            .expect("CRN should be derived from the workspace claim")
            .to_string();
        assert!(crn.starts_with("crn:"), "unexpected CRN: {crn}");
        assert!(
            crn.contains("7366ITCXSAPCH5TN"),
            "CRN should carry the token's workspace, got: {crn}"
        );
    }

    #[test]
    fn build_from_token_succeeds_without_a_crn_when_the_workspace_claim_is_absent() {
        let region = Region::aws("ap-southeast-2").expect("valid region");
        // A non-JWT access token: the workspace claim can't be decoded, so CRN
        // derivation is skipped (it is best-effort) but the build still succeeds.
        let token = raw_token("not-a-jwt");

        let strategy = DeviceSessionStrategy::with_token(region, "my-client", token)
            .base_url(base_url())
            .skip_token_verification()
            .build()
            .expect("build should succeed even when the CRN can't be derived");

        assert!(
            strategy.workspace_crn().is_none(),
            "CRN should be None when the token has no decodable workspace claim"
        );
    }

    /// Verifying pins the session to its own workspace, so there must be one.
    #[test]
    fn build_refuses_a_session_with_no_workspace_claim_unless_verification_is_skipped() {
        let region = Region::aws("ap-southeast-2").expect("valid region");
        // A non-JWT access token: the workspace claim can't be decoded, so CRN
        // derivation is skipped (it is best-effort) but the build still succeeds.
        let token = raw_token("not-a-jwt");

        let result = DeviceSessionStrategy::with_token(region, "my-client", token)
            .base_url(base_url())
            .build();

        assert!(
            result.is_err(),
            "a session that cannot be pinned to a workspace should be refused"
        );
    }

    /// A session for another workspace is refused when the strategy is built,
    /// before `AutoRefresh` exists: a near-expiry one would otherwise be
    /// refreshed on the first `get_token`, consuming a credential that
    /// belongs to someone else.
    #[test]
    fn build_rejects_a_session_from_another_workspace() {
        let region = Region::aws("ap-southeast-2").expect("valid region");
        let token = jwt_token(claims_with_workspace("7366ITCXSAPCH5TN"));
        let other: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY"
            .parse()
            .expect("valid crn");

        // The base URL is unreachable: nothing may be sent.
        let result = DeviceSessionStrategy::with_token(region, "my-client", token)
            .base_url(base_url())
            .workspace_crn(&other)
            .build();

        assert!(
            matches!(result, Err(AuthError::WorkspaceMismatch(_))),
            "a session for another workspace must be refused at build, got {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn get_token_accepts_a_token_from_the_pinned_workspace() {
        let region = Region::aws("ap-southeast-2").expect("valid region");
        let token = jwt_token(claims_with_workspace("7366ITCXSAPCH5TN"));
        let same: Crn = "crn:ap-southeast-2.aws:7366ITCXSAPCH5TN"
            .parse()
            .expect("valid crn");

        let strategy = DeviceSessionStrategy::with_token(region, "my-client", token)
            .base_url(base_url())
            .workspace_crn(&same)
            .skip_token_verification()
            .build()
            .expect("build should succeed");

        (&strategy)
            .get_token()
            .await
            .expect("matching workspace should pass");
    }

    /// Saved sessions built with verification on, refreshed or verified
    /// through a stub CTS.
    #[cfg(not(target_arch = "wasm32"))]
    mod given_a_verified_saved_session {
        use std::sync::Arc;

        use super::*;
        use crate::error::RequestError;
        use crate::test_support::signing::{claims, jwks, StubCts, KEY_A};
        use crate::transport::{HttpRequest, HttpResponse};

        const ISSUER: &str = "https://ap-southeast-2.aws.cts.cipherstashmanaged.net/";
        const WORKSPACE: &str = "ZVATKW3VHMFG27DY";
        const OTHER_WORKSPACE: &str = "AAAAAAAAAAAAAAAA";

        /// The real CTS's keys behind `jwks`, plus an `/oauth/token` that
        /// answers every refresh with `refreshed`.
        struct RefreshingCts {
            keys: Arc<StubCts>,
            refreshed: String,
        }

        impl HttpTransport for RefreshingCts {
            async fn send(&self, request: HttpRequest) -> Result<HttpResponse, RequestError> {
                if request.method() == "POST" && request.url().path().ends_with("/oauth/token") {
                    // The stub has no such endpoint; it keeps the record.
                    let _ = self.keys.send(request).await;
                    let body = serde_json::json!({
                        "access_token": self.refreshed,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "rotated-refresh-token",
                    });
                    return Ok(HttpResponse::new(
                        200,
                        Vec::new(),
                        body.to_string().into_bytes(),
                    ));
                }
                self.keys.send(request).await
            }
        }

        /// A session for `WORKSPACE` issued by `iss`, saved with `region` in
        /// a fresh store, `expired` or not. Returns the store's directory
        /// (to keep it alive) and the profile store.
        fn saved_session(
            iss: &str,
            region: &str,
            expired: bool,
        ) -> (tempfile::TempDir, ProfileStore) {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = ProfileStore::new(dir.path());
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let mut saved = crate::test_support::raw_token(&KEY_A.jwt(claims(iss, WORKSPACE)));
            if expired {
                saved.expires_at = 0;
            }
            saved.set_region(region);
            saved.set_client_id("client-id");
            ws_store.save_profile(&saved).expect("save session");
            (dir, store)
        }

        /// The expired saved session refreshed into a token for `workspace`,
        /// genuinely signed by the trusted CTS.
        async fn refreshed_into(workspace: &str) -> Result<ServiceToken, AuthError> {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", true);
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let cts = RefreshingCts {
                keys: StubCts::serving(jwks(&[&KEY_A])),
                refreshed: KEY_A.jwt(claims(ISSUER, workspace)),
            };
            let strategy = DeviceSessionStrategy::with_workspace_store(ws_store)
                .base_url("https://auth.example.com/".parse().expect("valid url"))
                .transport(cts)
                .build()
                .expect("build should succeed for a session of this workspace");
            (&strategy).get_token().await
        }

        #[tokio::test]
        async fn get_token_refuses_a_refreshed_token_for_another_workspace() {
            let result = refreshed_into(OTHER_WORKSPACE).await;

            assert!(
                matches!(result, Err(AuthError::WorkspaceMismatch(_))),
                "a refreshed token for another workspace must be refused, got {:?}",
                result.map(|_| "a token")
            );
        }

        #[tokio::test]
        async fn get_token_accepts_a_refreshed_token_for_the_same_workspace() {
            let result = refreshed_into(WORKSPACE).await;

            assert!(
                result.is_ok(),
                "a refreshed token for the session's own workspace must be accepted, got {:?}",
                result.err()
            );
        }

        /// Verification pins a saved session to its own workspace. With it
        /// skipped, one whose workspace cannot be read is still usable.
        #[tokio::test]
        async fn an_unreadable_workspace_matters_only_when_verifying() {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", false);
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let mut saved: Token = ws_store.load_profile().expect("saved session");
            saved.access_token = crate::SecretToken::new("opaque");
            ws_store.save_profile(&saved).expect("save session");
            let builder = || {
                DeviceSessionStrategy::with_workspace_store(ws_store.clone())
                    .base_url("https://auth.example.com/".parse().expect("valid url"))
            };

            assert!(builder().build().is_err(), "verifying needs a workspace");

            let strategy = builder().skip_token_verification().build().expect("build");
            let token = (&strategy).get_token().await.expect("a token");
            assert_eq!(token.as_str(), "opaque");
        }

        /// The auth URL points at a mock, which answers the refresh with a
        /// token of its own. The trusted CTS never saw the refresh token, so
        /// the saved session still works once the URL is corrected.
        #[tokio::test]
        async fn a_refresh_the_trusted_cts_did_not_answer_leaves_the_session_alone() {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", true);
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let before: Token = ws_store.load_profile().expect("saved session");
            // For another workspace too, which would otherwise clear the
            // session as one whose refresh token is spent.
            for workspace in [WORKSPACE, OTHER_WORKSPACE] {
                let cts = RefreshingCts {
                    keys: StubCts::serving(jwks(&[&KEY_A])),
                    refreshed: KEY_A.jwt(claims("https://mock.example.com/", workspace)),
                };
                let strategy = DeviceSessionStrategy::with_workspace_store(ws_store.clone())
                    .base_url("https://auth.example.com/".parse().expect("valid url"))
                    .transport(cts)
                    .build()
                    .expect("build");

                let result = (&strategy).get_token().await;

                assert!(
                    matches!(result, Err(AuthError::InvalidToken(_))),
                    "the mock's token must be refused, got {:?}",
                    result.map(|_| "a token")
                );
                let after: Token = ws_store.load_profile().expect("saved session");
                assert_eq!(
                    after.access_token().as_str(),
                    before.access_token().as_str()
                );
                assert_eq!(
                    after.refresh_token().map(|t| t.as_str()),
                    before.refresh_token().map(|t| t.as_str())
                );
            }
        }

        /// The clock here is ahead of CTS's: the token's own `exp` has passed
        /// though the session was saved as good for another hour.
        #[tokio::test]
        async fn a_session_whose_jwt_has_expired_is_refreshed_not_refused() {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", false);
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let mut lapsed = claims(ISSUER, WORKSPACE);
            lapsed["exp"] = (crate::token::now_unix_secs() - 600).into();
            let mut saved: Token = ws_store.load_profile().expect("saved session");
            let fresh = crate::test_support::raw_token(&KEY_A.jwt(claims(ISSUER, WORKSPACE)));
            saved.access_token = crate::SecretToken::new(KEY_A.jwt(lapsed));
            ws_store.save_profile(&saved).expect("save session");
            let crn: Crn = format!("crn:ap-southeast-2.aws:{WORKSPACE}")
                .parse()
                .expect("valid crn");
            let verifier = DeviceSessionVerifier::new(crn, StubCts::serving(jwks(&[&KEY_A])))
                .expect("verifier");
            assert!(!saved.is_expired(), "the session claims to be fresh");
            assert!(verifier.is_expired(&saved), "its JWT is not");
            assert!(!verifier.is_expired(&fresh), "one with a good JWT is");
            let refreshed = KEY_A.jwt(claims(ISSUER, WORKSPACE));
            let strategy = DeviceSessionStrategy::with_workspace_store(ws_store)
                .base_url("https://auth.example.com/".parse().expect("valid url"))
                .transport(RefreshingCts {
                    keys: StubCts::serving(jwks(&[&KEY_A])),
                    refreshed: refreshed.clone(),
                })
                .build()
                .expect("build");

            let token = (&strategy).get_token().await.expect("a refreshed token");

            assert_eq!(token.as_str(), refreshed);
        }

        /// A strategy given a verifier fetches no keys of its own, and is held
        /// to the verifier's workspace.
        #[tokio::test]
        async fn a_strategy_given_a_verifier_uses_its_keys_and_workspace() {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", false);
            let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
            let saved: Token = ws_store.load_profile().expect("saved session");
            let verifier = |workspace: &str, cts: &Arc<StubCts>| {
                let crn = format!("crn:ap-southeast-2.aws:{workspace}")
                    .parse()
                    .expect("valid crn");
                DeviceSessionVerifier::new(crn, Arc::clone(cts)).expect("verifier")
            };
            let keys = StubCts::serving(jwks(&[&KEY_A]));
            let own = verifier(WORKSPACE, &keys);
            own.verify(&saved).await.expect("the session verifies");
            let transport = StubCts::serving(jwks(&[&KEY_A]));
            let build = |verifier: &DeviceSessionVerifier| {
                DeviceSessionStrategy::with_workspace_store(ws_store.clone())
                    .base_url("https://auth.example.com/".parse().expect("valid url"))
                    .transport(Arc::clone(&transport))
                    .verifier(verifier)
                    .build()
            };

            let strategy = build(&own).expect("build");
            (&strategy).get_token().await.expect("a token");

            assert_eq!(keys.jwks_requests().len(), 1, "the keys are fetched once");
            assert!(transport.jwks_requests().is_empty(), "and by the verifier");
            assert!(
                matches!(
                    build(&verifier(OTHER_WORKSPACE, &keys)),
                    Err(AuthError::WorkspaceMismatch(_))
                ),
                "a session for another workspace is refused"
            );
        }

        #[test]
        fn keys_are_shared_only_over_the_bundled_transport() {
            let (_dir, store) = saved_session(ISSUER, "ap-southeast-2.aws", false);
            let saved = || crate::test_support::raw_token(&KEY_A.jwt(claims(ISSUER, WORKSPACE)));
            let region = Region::aws("ap-southeast-2").expect("valid region");
            for build in [
                &(|| DeviceSessionStrategy::with_profile(store.clone()))
                    as &dyn Fn() -> DeviceSessionStrategyBuilder,
                &|| DeviceSessionStrategy::with_token(region, "client-id", saved()),
            ] {
                // `with_profile` needs a current workspace, which the CRN names.
                let crn: Crn = format!("crn:ap-southeast-2.aws:{WORKSPACE}")
                    .parse()
                    .expect("valid crn");
                let shares = |builder: DeviceSessionStrategyBuilder| {
                    let strategy = builder.workspace_crn(&crn).build().expect("build");
                    strategy.verifier.expect("a verifier").shares_keys()
                };
                assert!(shares(build()), "over the bundled transport");
                assert!(
                    !shares(build().transport(StubCts::serving(jwks(&[&KEY_A])))),
                    "over the caller's own"
                );
            }
        }

        /// The session is genuinely Virginia's; the CRN says Sydney. The CRN
        /// wins. Refreshing the session would spend its refresh token at
        /// Virginia's CTS for a token this strategy must refuse, so nothing is
        /// sent, and the session still works once the CRN is corrected.
        #[tokio::test]
        async fn a_session_from_another_region_is_refused_and_not_refreshed() {
            let virginia = Region::new("us-east-1.aws").expect("valid region");
            let virginia_issuer = CtsServiceDiscovery::endpoint(virginia)
                .expect("virginia CTS")
                .to_string();
            let sydney: Crn = format!("crn:ap-southeast-2.aws:{WORKSPACE}")
                .parse()
                .expect("valid crn");
            for expired in [false, true] {
                let (_dir, store) = saved_session(&virginia_issuer, "us-east-1.aws", expired);
                let ws_store = store.workspace_store(WORKSPACE).expect("workspace store");
                let before: Token = ws_store.load_profile().expect("saved session");
                let keys = StubCts::serving(jwks(&[&KEY_A]));

                let built = DeviceSessionStrategy::with_profile(store)
                    .transport(RefreshingCts {
                        keys: Arc::clone(&keys),
                        refreshed: KEY_A.jwt(claims(&virginia_issuer, WORKSPACE)),
                    })
                    .workspace_crn(&sydney)
                    .build();
                assert!(
                    matches!(built, Err(AuthError::InvalidToken(_))),
                    "expired {expired}: refused when built"
                );
                assert_eq!(keys.requests(), [], "expired {expired}: nothing is sent");
                let after: Token = ws_store.load_profile().expect("saved session");
                assert_eq!(
                    after.refresh_token().map(|t| t.as_str()),
                    before.refresh_token().map(|t| t.as_str())
                );
            }
        }
    }
}
