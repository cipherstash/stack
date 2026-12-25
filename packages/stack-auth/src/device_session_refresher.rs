use std::sync::Arc;

use cts_common::WorkspaceId;
use url::Url;

use stack_profile::ProfileStore;
#[cfg(not(target_arch = "wasm32"))]
use stack_profile::{FileLockGuard, ProfileData};

use crate::refresher::Refresher;
use crate::token_verifier::TokenVerifier;
use crate::transport::SharedTransport;
use crate::{AuthError, SecretToken, Token};

/// Implements [`Refresher`] using OAuth refresh tokens.
///
/// Optionally owns a [`ProfileStore`] for persisting refreshed tokens to disk.
/// When the store is `None`, tokens are cached in memory only. On wasm32 the
/// embedding host must hold the refresh lock across the whole refresh call.
pub(crate) struct DeviceSessionRefresher {
    store: Option<ProfileStore>,
    base_url: Url,
    client_id: String,
    region: String,
    device_instance_id: Option<String>,
    transport: SharedTransport,
    /// When set, a refreshed token for any other workspace is refused before
    /// it is cached or written to the store.
    expected_workspace: Option<WorkspaceId>,
    /// When set, a refreshed token it disowns is not written to the store.
    verifier: Option<Arc<TokenVerifier>>,
    /// Set once an exchange consumed this session's refresh credential and
    /// returned a token we refused. The credential cannot be replayed (the
    /// issuer would revoke the chain), so every later refresh through this
    /// refresher asks for a new sign-in instead.
    credential_consumed: std::sync::atomic::AtomicBool,
}

impl DeviceSessionRefresher {
    pub(crate) fn new(
        store: Option<ProfileStore>,
        base_url: Url,
        client_id: impl Into<String>,
        region: impl Into<String>,
        device_instance_id: Option<String>,
        transport: SharedTransport,
    ) -> Self {
        Self {
            store,
            base_url,
            client_id: client_id.into(),
            region: region.into(),
            device_instance_id,
            transport,
            expected_workspace: None,
            verifier: None,
            credential_consumed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Refuse, before it is cached or saved, any refreshed token that is not
    /// for `workspace`. Otherwise a session for another workspace would be
    /// written over this profile's, where a sibling process would pick it up.
    pub(crate) fn pinned_to(mut self, workspace: Option<WorkspaceId>) -> Self {
        self.expected_workspace = workspace;
        self
    }

    /// Leave the saved session alone when `verifier` disowns the refreshed
    /// token.
    pub(crate) fn verified_by(mut self, verifier: Option<Arc<TokenVerifier>>) -> Self {
        self.verifier = verifier;
        self
    }

    fn check_workspace(&self, token: &Token) -> Result<(), AuthError> {
        ensure_workspace(token, self.expected_workspace)
    }
}

/// Refuse `token` unless it is for `expected` (no pin: accept it). Used on
/// the session a strategy starts from as well as on refreshed tokens, so a
/// session for another workspace never reaches `AutoRefresh`, whose refresh
/// would consume that session's credential.
pub(crate) fn ensure_workspace(
    token: &Token,
    expected: Option<WorkspaceId>,
) -> Result<(), AuthError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let token_workspace = token.workspace_id()?;
    if token_workspace != expected {
        return Err(AuthError::WorkspaceMismatch(
            crate::error::WorkspaceMismatch {
                expected_workspace: expected,
                token_workspace,
            },
        ));
    }
    Ok(())
}

impl Refresher for DeviceSessionRefresher {
    type Credential = SecretToken;

    fn save(&self, _token: &Token) {
        // No-op: persistence happens inside `refresh` while the cross-process
        // file lock is held, so a sibling process can't observe a stale
        // refresh token after we've burned it. Saving again here would
        // either be a redundant rewrite of the same content or — worse, if
        // the in-memory and on-disk tokens have diverged — clobber a sibling
        // process's rotation result.
    }

    fn try_credential(&self, token: Option<&mut Token>) -> Option<Self::Credential> {
        token.and_then(|t| t.take_refresh_token())
    }

    fn restore(&self, token: &mut Token, credential: Self::Credential) {
        token.refresh_token = Some(credential);
    }

    async fn refresh(&self, credential: &Self::Credential) -> Result<Token, AuthError> {
        use std::sync::atomic::Ordering;
        if self.credential_consumed.load(Ordering::SeqCst) {
            return Err(AuthError::NotAuthenticated(crate::error::NotAuthenticated));
        }
        // Cross-process refresh lock: only one process should be exchanging
        // a refresh token with the upstream IdP at a time. Without this,
        // two CLI invocations sharing `~/.cipherstash` both load the same
        // refresh token, both POST `/oauth/token`, and the second one trips
        // Clerk's refresh-token-rotation replay detection — Clerk revokes
        // the entire chain and every subsequent attempt fails with
        // "invalid grant".
        //
        // The lock is held across the HTTP exchange and the on-disk save so
        // a sibling process picks up the rotated token before attempting
        // its own refresh.
        #[cfg(not(target_arch = "wasm32"))]
        let _lock = self.acquire_refresh_lock().await?;
        // On wasm32 this is the host's responsibility: the Go credential
        // binding holds the sibling auth.json lock across its refresh export.
        // WASI preview 1 has no file-lock operation for this arm to call.

        // After acquiring the lock, the disk may already hold a fresher
        // token that another process just rotated to. Burn our (now-stale)
        // credential against Clerk and we'd get "already used"; return the
        // disk copy directly instead.
        if let Some(disk_token) = self.load_freshly_refreshed_token(credential) {
            tracing::debug!(
                "refresh skipped: another process rotated the token while we waited on the lock"
            );
            self.check_workspace(&disk_token)?;
            return Ok(disk_token);
        }

        let mut token = Token::refresh_with(
            &self.transport,
            credential,
            &self.base_url,
            &self.client_id,
            self.device_instance_id.as_deref(),
        )
        .await?;
        token.set_region(&self.region);
        token.set_client_id(&self.client_id);
        if let Some(ref id) = self.device_instance_id {
            token.set_device_instance_id(id);
        }

        // Something other than the trusted CTS answered, such as a mock that
        // `CS_CTS_HOST` names. The session is the trusted CTS's (the strategy
        // is not built otherwise), so nothing else can have rotated the
        // credential it was sent. Keep that credential, and the saved session.
        // The strategy refuses the token when it verifies it.
        if self
            .verifier
            .as_ref()
            .is_some_and(|verifier| verifier.disowns(&token))
        {
            tracing::warn!("not saving a refreshed token the trusted CTS did not issue");
            token.refresh_token = Some(credential.clone());
            return Ok(token);
        }

        // Before anything is saved or cached: a rejected token must leave
        // this profile's saved session alone.
        if let Err(err) = self.check_workspace(&token) {
            // The saved session is left alone, unless the issuer rotated the
            // credential: then the saved copy is spent, and a retry (here or
            // in another process) would replay it and get the whole chain
            // revoked. Drop it so the next attempt asks for a sign-in.
            let rotated = token
                .refresh_token()
                .is_some_and(|new| new.as_str() != credential.as_str());
            if rotated {
                self.credential_consumed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                if let Some(store) = &self.store {
                    // A spent credential left on disk can be replayed by the
                    // next process, so a failure to clear it is the error the
                    // caller sees, not the mismatch.
                    store.clear_profile::<Token>().map_err(|clear_err| {
                        tracing::error!(%clear_err, "failed to clear a consumed session");
                        AuthError::from(clear_err)
                    })?;
                }
            }
            return Err(err);
        }

        // Persist while holding the lock — any sibling process waiting on
        // the lock will read the rotated token on their next attempt and
        // skip burning their stale credential.
        self.persist_refreshed(&token)?;

        Ok(token)
    }
}

impl DeviceSessionRefresher {
    /// Acquire the cross-process refresh lock on `auth.json`, off the async
    /// runtime thread so we don't block other tasks. Returns `None` when no
    /// `ProfileStore` is configured (in-memory refreshers can't race against
    /// other processes since there's no shared state).
    #[cfg(not(target_arch = "wasm32"))]
    async fn acquire_refresh_lock(&self) -> Result<Option<FileLockGuard>, AuthError> {
        let Some(store) = self.store.clone() else {
            return Ok(None);
        };
        let lock = tokio::task::spawn_blocking(move || store.lock_exclusive(Token::FILENAME))
            .await
            // A join error is tokio's: it says only that the task panicked
            // or was cancelled, and is not ours to repeat.
            .map_err(|_| {
                AuthError::Server(crate::error::ServerError(
                    "refresh lock task join failed".to_owned(),
                ))
            })?
            .map_err(|e| {
                AuthError::Server(crate::error::ServerError(format!(
                    "failed to acquire refresh lock: {e}"
                )))
            })?;
        Ok(Some(lock))
    }

    /// Returns a token from disk if it has a *different* refresh token than
    /// the stale credential we were about to burn — that's the signature of
    /// another process having already rotated while we waited for the lock.
    /// Returns `None` if there's no on-disk token, it has no refresh token,
    /// or its refresh token still matches our credential (i.e. nothing has
    /// rotated and we genuinely do need to refresh).
    fn load_freshly_refreshed_token(&self, credential: &SecretToken) -> Option<Token> {
        let store = self.store.as_ref()?;
        let disk_token: Token = store.load_profile().ok()?;
        let disk_refresh = disk_token.refresh_token()?;
        if disk_refresh.as_str() != credential.as_str() {
            Some(disk_token)
        } else {
            None
        }
    }

    /// Persist the freshly refreshed token to disk while the lock is held.
    /// A failure here must reach the caller: returning a token while disk
    /// still holds its consumed refresh token would hide a broken rotation.
    fn persist_refreshed(&self, token: &Token) -> Result<(), AuthError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        store.save_profile(token).map_err(|err| {
            tracing::error!(%err, "failed to persist refreshed token to disk");
            AuthError::from(err)
        })?;
        tracing::debug!("refreshed token saved to disk");
        Ok(())
    }
}

#[cfg(test)]
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::transport::default_transport;
    use mocktail::prelude::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const WORKSPACE_ID: &str = "ZVATKW3VHMFG27DY";

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn token_on_disk(access: &str, refresh: &str) -> Token {
        Token {
            access_token: SecretToken::new(access),
            refresh_token: Some(SecretToken::new(refresh)),
            token_type: "Bearer".to_string(),
            expires_at: now() + 3600,
            region: Some("ap-southeast-2.aws".to_string()),
            client_id: Some("cli".to_string()),
            device_instance_id: None,
            federated_from: None,
        }
    }

    async fn start_server(mocks: MockSet) -> MockServer {
        let server = MockServer::new_http("oauth-refresher-lock-test").with_mocks(mocks);
        server.start().await.unwrap();
        server
    }

    fn refresher_with_disk_token(
        dir: &tempfile::TempDir,
        base_url: Url,
        on_disk: Token,
    ) -> DeviceSessionRefresher {
        let store = ProfileStore::new(dir.path());
        store.init_workspace(WORKSPACE_ID).unwrap();
        let ws_store = store.current_workspace_store().unwrap();
        ws_store.save_profile(&on_disk).unwrap();
        DeviceSessionRefresher::new(
            Some(ws_store),
            base_url,
            "cli",
            "ap-southeast-2.aws",
            None,
            default_transport(),
        )
    }

    /// If disk holds a different refresh token than the credential we're
    /// holding, another process has already rotated. We must return the
    /// disk token rather than burning our stale credential against Clerk
    /// (which would respond "already used" and revoke the chain).
    #[tokio::test]
    async fn refresh_returns_disk_token_when_sibling_already_rotated() {
        // Mock server that errors if hit — proves the HTTP refresh is
        // skipped entirely on the lock-and-reload fast path.
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/oauth/token");
            then.bad_request().json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "must not be called"
            }));
        });
        let server = start_server(mocks).await;
        let dir = tempfile::tempdir().unwrap();

        // Disk has v2 (the rotated refresh token); in-memory credential is
        // v1 (stale — the one we'd otherwise replay).
        let disk = token_on_disk("rotated-access", "rotated-refresh");
        let refresher = refresher_with_disk_token(&dir, server.url(""), disk);

        let stale_credential = SecretToken::new("stale-refresh");
        let result = refresher.refresh(&stale_credential).await.unwrap();

        assert_eq!(
            result.access_token().as_str(),
            "rotated-access",
            "refresh should return the disk-cached rotated token"
        );
        assert_eq!(
            result.refresh_token().unwrap().as_str(),
            "rotated-refresh",
            "rotated refresh token from disk should flow through"
        );
    }

    /// If disk holds the *same* refresh token as our credential, no sibling
    /// has rotated and we genuinely need to call Clerk. The refreshed
    /// token must be persisted to disk while the lock is held so a sibling
    /// won't replay it.
    #[tokio::test]
    async fn refresh_calls_upstream_and_persists_when_disk_matches() {
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/oauth/token");
            then.json(serde_json::json!({
                "access_token": "new-access",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "new-refresh"
            }));
        });
        let server = start_server(mocks).await;
        let dir = tempfile::tempdir().unwrap();

        let disk = token_on_disk("old-access", "matching-refresh");
        let refresher = refresher_with_disk_token(&dir, server.url(""), disk);

        let credential = SecretToken::new("matching-refresh");
        let result = refresher.refresh(&credential).await.unwrap();

        assert_eq!(
            result.access_token().as_str(),
            "new-access",
            "refresh should return the new access token"
        );
        assert_eq!(
            result.refresh_token().unwrap().as_str(),
            "new-refresh",
            "refresh should return the rotated refresh token"
        );
        // The `/oauth/token` response carries neither; the refresher stamps
        // them, and a token without its region cannot derive its workspace
        // CRN on the next load.
        assert_eq!(
            result.region(),
            Some("ap-southeast-2.aws"),
            "refresh should preserve the region"
        );
        assert_eq!(
            result.client_id(),
            Some("cli"),
            "refresh should preserve the client id"
        );

        // Persistence must have happened inside refresh() while the lock
        // was held — so disk now reflects the rotated state.
        let on_disk: Token = ProfileStore::new(dir.path())
            .workspace_store(WORKSPACE_ID)
            .unwrap()
            .load_profile()
            .unwrap();
        assert_eq!(
            on_disk.access_token().as_str(),
            "new-access",
            "the rotated access token should be persisted"
        );
        assert_eq!(
            on_disk.refresh_token().unwrap().as_str(),
            "new-refresh",
            "the rotated refresh token should be persisted"
        );
        assert_eq!(
            on_disk.region(),
            Some("ap-southeast-2.aws"),
            "the region should be persisted"
        );
        assert_eq!(
            on_disk.client_id(),
            Some("cli"),
            "the client id should be persisted"
        );
    }

    /// A refresh that returns another workspace's token must be refused before
    /// anything is saved: the profile's own session has to survive intact. The
    /// issuer did not rotate the credential here, so the saved one is still good.
    #[tokio::test]
    async fn a_refreshed_token_for_another_workspace_is_refused_and_not_saved() {
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/oauth/token");
            then.json(serde_json::json!({
                "access_token": crate::test_support::jwt_with_workspace("AAAAAAAAAAAAAAAA"),
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "matching-refresh"
            }));
        });
        let server = start_server(mocks).await;
        let dir = tempfile::tempdir().unwrap();

        let disk = token_on_disk("own-access", "matching-refresh");
        let refresher = refresher_with_disk_token(&dir, server.url(""), disk)
            .pinned_to(Some(WorkspaceId::try_from(WORKSPACE_ID).unwrap()));

        let err = refresher
            .refresh(&SecretToken::new("matching-refresh"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::WorkspaceMismatch(_)),
            "a token for another workspace must be refused, got {err:?}"
        );

        let on_disk: Token = ProfileStore::new(dir.path())
            .workspace_store(WORKSPACE_ID)
            .unwrap()
            .load_profile()
            .unwrap();
        assert_eq!(
            on_disk.access_token().as_str(),
            "own-access",
            "the saved session must not be overwritten by the rejected token"
        );
        assert_eq!(
            on_disk.refresh_token().unwrap().as_str(),
            "matching-refresh",
            "the saved refresh token must be untouched"
        );
    }

    /// The issuer rotated the credential and returned another workspace's
    /// token. The saved credential is spent, so neither a retry on this
    /// refresher nor a reopened profile may replay it: the issuer must see
    /// exactly one exchange and every retry must ask for a new sign-in.
    #[tokio::test]
    async fn a_rotated_credential_with_a_wrong_workspace_token_is_not_replayed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        let wrong_token = crate::test_support::jwt_with_workspace("AAAAAAAAAAAAAAAA");
        let app = axum::Router::new().route(
            "/oauth/token",
            axum::routing::post(move || {
                let counter = Arc::clone(&counter_clone);
                let wrong_token = wrong_token.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!({
                        "access_token": wrong_token,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "rotated-refresh"
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base_url = Url::parse(&format!("http://{addr}")).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let refresher =
            refresher_with_disk_token(&dir, base_url, token_on_disk("own-access", "spent-refresh"))
                .pinned_to(Some(WorkspaceId::try_from(WORKSPACE_ID).unwrap()));
        let credential = SecretToken::new("spent-refresh");

        let first = refresher.refresh(&credential).await.unwrap_err();
        assert!(
            matches!(first, AuthError::WorkspaceMismatch(_)),
            "the rejected exchange reports the mismatch, got {first:?}"
        );

        // Retry on the same refresher: no second exchange.
        let retry = refresher.refresh(&credential).await.unwrap_err();
        assert!(
            matches!(retry, AuthError::NotAuthenticated(_)),
            "a retry must ask for a new sign-in, got {retry:?}"
        );

        // Reopen the profile: the spent session is gone.
        let reopened = ProfileStore::new(dir.path())
            .workspace_store(WORKSPACE_ID)
            .unwrap()
            .load_profile::<Token>();
        assert!(
            reopened.is_err(),
            "the spent session must not be loadable again"
        );

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "the issuer must see exactly one exchange"
        );
    }

    /// If the spent session cannot be removed, the caller must hear that, not
    /// only the mismatch: the credential is still on disk to be replayed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_spent_session_that_cannot_be_cleared_is_reported() {
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/oauth/token");
            then.json(serde_json::json!({
                "access_token": crate::test_support::jwt_with_workspace("AAAAAAAAAAAAAAAA"),
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "rotated-refresh"
            }));
        });
        let server = start_server(mocks).await;
        let dir = tempfile::tempdir().unwrap();
        let refresher = refresher_with_disk_token(
            &dir,
            server.url(""),
            token_on_disk("own-access", "spent-refresh"),
        )
        .pinned_to(Some(WorkspaceId::try_from(WORKSPACE_ID).unwrap()));

        // A directory where the profile file should be: unlink fails.
        fn find(dir: &std::path::Path) -> Option<std::path::PathBuf> {
            for entry in std::fs::read_dir(dir).ok()? {
                let path = entry.ok()?.path();
                if path.is_dir() {
                    if let Some(found) = find(&path) {
                        return Some(found);
                    }
                } else if path.file_name().is_some_and(|n| n == Token::FILENAME) {
                    return Some(path);
                }
            }
            None
        }
        let profile = find(dir.path()).expect("the saved profile");
        std::fs::remove_file(&profile).unwrap();
        std::fs::create_dir(&profile).unwrap();

        let err = refresher
            .refresh(&SecretToken::new("spent-refresh"))
            .await
            .unwrap_err();
        assert!(
            !matches!(err, AuthError::WorkspaceMismatch(_)),
            "the clear failure must surface, got {err:?}"
        );
    }

    /// The refresh response does not echo the device instance (CIP-2793), so
    /// a device-bound refresher re-attaches it: the next refresh has to
    /// present the same instance, and it reads it from this token.
    #[tokio::test]
    async fn refresh_carries_the_device_instance_through() {
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/oauth/token");
            then.json(serde_json::json!({
                "access_token": "new-access",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "new-refresh"
            }));
        });
        let server = start_server(mocks).await;
        let dir = tempfile::tempdir().unwrap();

        let store = ProfileStore::new(dir.path());
        store.init_workspace(WORKSPACE_ID).unwrap();
        let ws_store = store.current_workspace_store().unwrap();
        ws_store
            .save_profile(&token_on_disk("old-access", "matching-refresh"))
            .unwrap();
        let refresher = DeviceSessionRefresher::new(
            Some(ws_store),
            server.url(""),
            "cli",
            "ap-southeast-2.aws",
            Some("device-7".to_string()),
            default_transport(),
        );

        let result = refresher
            .refresh(&SecretToken::new("matching-refresh"))
            .await
            .unwrap();
        assert_eq!(
            result.device_instance_id(),
            Some("device-7"),
            "refresh should preserve the device instance"
        );

        let on_disk: Token = ProfileStore::new(dir.path())
            .workspace_store(WORKSPACE_ID)
            .unwrap()
            .load_profile()
            .unwrap();
        assert_eq!(
            on_disk.device_instance_id(),
            Some("device-7"),
            "the rotated token on disk should keep the device instance"
        );
    }

    /// Concurrent in-process calls to `refresh` must not produce a stale
    /// replay. The first to acquire the lock rotates; the second sees the
    /// disk has changed and returns the disk token without burning its
    /// stale credential. Verified by upstream call counter.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_refreshes_only_call_upstream_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        let app = axum::Router::new().route(
            "/oauth/token",
            axum::routing::post(move || {
                let counter = Arc::clone(&counter_clone);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    // Small delay so the second caller is reliably waiting
                    // on the lock while we serve this response.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    axum::Json(serde_json::json!({
                        "access_token": "rotated-access",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "rotated-refresh"
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base_url = Url::parse(&format!("http://{addr}")).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        store.init_workspace(WORKSPACE_ID).unwrap();
        let ws_store = store.current_workspace_store().unwrap();
        ws_store
            .save_profile(&token_on_disk("old-access", "shared-refresh"))
            .unwrap();

        // Two separate DeviceSessionRefresher instances sharing the same on-disk
        // profile — same shape as two processes with the same ~/.cipherstash.
        let r1 = Arc::new(DeviceSessionRefresher::new(
            Some(ws_store.clone()),
            base_url.clone(),
            "cli",
            "ap-southeast-2.aws",
            None,
            default_transport(),
        ));
        let r2 = Arc::new(DeviceSessionRefresher::new(
            Some(ws_store),
            base_url,
            "cli",
            "ap-southeast-2.aws",
            None,
            default_transport(),
        ));

        let cred1 = SecretToken::new("shared-refresh");
        let cred2 = SecretToken::new("shared-refresh");

        let r1c = Arc::clone(&r1);
        let h1 = tokio::spawn(async move { r1c.refresh(&cred1).await });
        let r2c = Arc::clone(&r2);
        let h2 = tokio::spawn(async move { r2c.refresh(&cred2).await });

        let (a, b) = tokio::join!(h1, h2);
        let a = a.unwrap().unwrap();
        let b = b.unwrap().unwrap();

        assert_eq!(a.access_token().as_str(), "rotated-access");
        assert_eq!(b.access_token().as_str(), "rotated-access");
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "exactly one upstream refresh — the second caller must take the lock-and-reload fast path"
        );
    }
}
