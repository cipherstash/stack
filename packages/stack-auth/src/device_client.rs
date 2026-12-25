//! Post-login device client provisioning.
//!
//! After a device-code login, the caller must create a client in ZeroKMS and
//! persist the resulting secret key to disk. This module provides the
//! orchestration logic so that any consumer (not just the CLI) can perform
//! this step.

use cts_common::Region;
use stack_profile::{DeviceIdentity, ErrorPayload, ProfileStore};
use uuid::Uuid;
use zerokms_protocol::{CreateClientRequest, CreateClientResponse, ViturKeyMaterial, ViturRequest};

use crate::error::RequestError;
use crate::transport::{self, ReqwestTransport};
use crate::{ensure_trailing_slash, token_verifier, AuthError, ServiceToken, Token};

// ---------------------------------------------------------------------------
// Secret key file (output)
// ---------------------------------------------------------------------------

const SECRET_KEY_FILENAME: &str = "secretkey.json";
const SECRET_KEY_MODE: u32 = 0o600;

/// The on-disk shape of `secretkey.json`.
///
/// Must stay in sync with `cipherstash_client::zerokms::SecretKey` which
/// deserializes this file. If that type moves to a shared crate, replace
/// this with a re-export.
#[derive(serde::Serialize)]
struct SecretKeyFile {
    client_id: Uuid,
    client_key: ViturKeyMaterial,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during device client provisioning.
///
/// Each variant carries the miette code of the [`AuthError`](crate::AuthError)
/// it converts into, so a binding reports the same code either way.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum DeviceClientError {
    /// The profile store could not load or create required data.
    #[error("Profile error: {0}")]
    #[diagnostic(transparent)]
    Profile(#[from] stack_profile::ProfileError),

    /// Authentication token could not be loaded or decoded.
    #[error("Auth error: {0}")]
    #[diagnostic(transparent)]
    Auth(#[from] crate::AuthError),

    /// The HTTP request to ZeroKMS failed, or its response did not decode.
    #[error("ZeroKMS request failed: {0}")]
    #[diagnostic(transparent)]
    Request(#[from] RequestError),

    /// ZeroKMS returned a non-success, non-conflict status.
    ///
    /// The message gives the status alone. `body` is ZeroKMS's response
    /// text, kept for a caller in this process to inspect; no message or
    /// payload carries it (see [`ErrorPayload`] for the rule).
    #[error("ZeroKMS returned {status}")]
    #[diagnostic(code(stack_auth::server_error))]
    Server { status: u16, body: String },

    /// Failed to construct the ZeroKMS endpoint URL.
    #[error("Invalid ZeroKMS URL: {0}")]
    #[diagnostic(code(stack_auth::invalid_url))]
    InvalidUrl(#[from] url::ParseError),
}

impl ErrorPayload for DeviceClientError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        match self {
            Self::Profile(error) => error.payload(),
            Self::Auth(error) => error.payload(),
            Self::Request(_) | Self::InvalidUrl(_) => serde_json::Map::new(),
            Self::Server { status, .. } => {
                stack_profile::diagnostic::payload([("status", (*status).into())])
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Provision a device client after login.
///
/// Loads the auth token and device identity from disk, creates a client in
/// ZeroKMS (on the workspace's default keyset), and persists the resulting
/// secret key to the profile store.
///
/// If the secret key already exists on disk, or the server returns 409
/// (conflict), this is a no-op.
///
/// The saved token is verified first against the CTS for the region saved with
/// it, because it names the ZeroKMS that issues the secret key.
///
/// # Errors
///
/// - [`DeviceClientError::Auth`]: the saved token has expired, does not verify,
///   or its signing keys could not be fetched.
/// - [`DeviceClientError::Profile`]: the profile could not be read or written.
/// - [`DeviceClientError::Request`], [`DeviceClientError::Server`]: ZeroKMS
///   could not be reached, or refused.
pub async fn bind_client_device(store: &ProfileStore) -> Result<(), DeviceClientError> {
    provision(store, true).await
}

/// [`bind_client_device`] without verifying the saved token.
///
/// Whoever controls the auth URL the session came from then chooses the ZeroKMS
/// that issues the secret key. Use it only for a CTS you control, such as a
/// local mock.
///
/// # Errors
///
/// As [`bind_client_device`], less those about verifying the token.
pub async fn bind_client_device_unverified(store: &ProfileStore) -> Result<(), DeviceClientError> {
    provision(store, false).await
}

/// Refuse a saved session the trusted CTS did not issue.
async fn verify_saved(token: &Token) -> Result<(), AuthError> {
    let region = token
        .region()
        .ok_or(AuthError::NotAuthenticated(crate::error::NotAuthenticated))?;
    let region = Region::new(region)?;
    // Said apart from a token that does not verify: logging in again fixes it.
    if token.is_expired() {
        return Err(AuthError::TokenExpired(crate::error::TokenExpired));
    }
    token_verifier::verify_login(token, region).await
}

async fn provision(store: &ProfileStore, verify_token: bool) -> Result<(), DeviceClientError> {
    let ws_store = store.current_workspace_store()?;

    if ws_store.exists(SECRET_KEY_FILENAME) {
        tracing::debug!("secret key already exists, skipping provisioning");
        return Ok(());
    }

    let token: Token = ws_store.load_profile()?;
    if verify_token {
        verify_saved(&token).await?;
    }
    let service_token = ServiceToken::new(token.access_token().clone());
    let zerokms_url = ensure_trailing_slash(service_token.zerokms_url()?);

    // DeviceIdentity is NOT workspace-scoped, so this reads from the root.
    let identity = DeviceIdentity::load_or_create(store)?;

    let request = CreateClientRequest {
        keyset_id: None,
        name: (&identity.device_name).into(),
        description: (&identity.device_name).into(),
    };

    let url = zerokms_url.join(CreateClientRequest::ENDPOINT)?;

    // Provisioning is native-only, so it always uses the bundled transport.
    let body = transport::json_body(&request)?;
    let response = transport::post(
        &transport::share(ReqwestTransport::default()),
        url,
        "application/json",
        // The shared transport adds `content-type` and the crate's
        // `user-agent`: ZeroKMS sees which client build provisioned the device.
        vec![(
            "authorization".to_string(),
            format!("Bearer {}", service_token.as_str()),
        )],
        body,
    )
    .await?;

    let status = response.status();

    if status == 409 {
        // Another client was already provisioned server-side.
        tracing::debug!("device client already exists, skipping");
        return Ok(());
    }

    if !response.is_success() {
        return Err(DeviceClientError::Server {
            status,
            body: response.text(),
        });
    }

    let created: CreateClientResponse = response.json()?;

    let secret_key = SecretKeyFile {
        client_id: created.id,
        client_key: created.client_key,
    };

    ws_store.save_with_mode(SECRET_KEY_FILENAME, &secret_key, SECRET_KEY_MODE)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretToken;
    use mocktail::prelude::*;
    use tempfile::TempDir;

    /// ZeroKMS's status is the payload; its response body is in neither the
    /// payload nor the message. A profile failure carries the profile's.
    #[test]
    fn a_server_error_carries_the_status_and_not_the_body() {
        let error = DeviceClientError::Server {
            status: 503,
            body: "marker-body".into(),
        };
        let payload = error.payload();
        assert_eq!(payload["status"], 503);
        let shown = format!("{error} {payload:?}");
        assert!(!shown.contains("marker-body"), "{shown}");

        let error = DeviceClientError::Profile(stack_profile::ProfileError::NotFound {
            path: "/profiles/auth.json".into(),
        });
        assert_eq!(error.payload()["path"], "/profiles/auth.json");
    }

    fn make_test_jwt(zerokms_url: impl std::fmt::Display) -> String {
        use jsonwebtoken::{encode, EncodingKey, Header};
        use std::time::{SystemTime, UNIX_EPOCH};

        let zerokms_url = zerokms_url.to_string();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = serde_json::json!({
            "iss": "https://cts.example.com/",
            "sub": "CS|test-user",
            "aud": "legacy-aud-value",
            "iat": now,
            "exp": now + 3600,
            "workspace": "ZVATKW3VHMFG27DY",
            "org_id": "org_test_default",
            "scope": "",
            "services": {
                "zerokms": zerokms_url,
            },
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"test-secret").unwrap(),
        )
        .unwrap()
    }

    const TEST_WORKSPACE_ID: &str = "ZVATKW3VHMFG27DY";

    fn save_test_token(store: &ProfileStore, access_token: &str) {
        use std::time::{SystemTime, UNIX_EPOCH};

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let token = Token {
            access_token: SecretToken::new(access_token),
            refresh_token: None,
            token_type: "Bearer".into(),
            expires_at: now + 3600,
            region: Some("eu-west-1.aws".to_string()),
            client_id: None,
            device_instance_id: None,
            federated_from: None,
        };
        store.init_workspace(TEST_WORKSPACE_ID).unwrap();
        let ws_store = store.current_workspace_store().unwrap();
        ws_store.save_profile(&token).unwrap();
    }

    fn client_response_json() -> serde_json::Value {
        serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "dataset_id": "00000000-0000-0000-0000-000000000099",
            "name": "test-device",
            "description": "test-device",
            "client_key": "dGVzdC1rZXktbWF0ZXJpYWw="
        })
    }

    async fn start_server(mocks: MockSet) -> MockServer {
        let server = MockServer::new_http("device-client-test").with_mocks(mocks);
        server.start().await.unwrap();
        server
    }

    #[tokio::test]
    async fn provisions_and_saves_secret_key() {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());

        // ZeroKMS sees which client build provisioned the device: the mock
        // only answers a request that names this crate, version and platform.
        let user_agent = format!(
            "stack-auth/{} ({} {})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
        );
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post()
                .path("/create-client")
                .header("user-agent", user_agent);
            then.json(client_response_json());
        });
        let server = start_server(mocks).await;

        let jwt = make_test_jwt(server.url("/"));
        save_test_token(&store, &jwt);

        bind_client_device_unverified(&store).await.unwrap();

        let ws_store = store.workspace_store(TEST_WORKSPACE_ID).unwrap();
        let saved: serde_json::Value = ws_store.load(SECRET_KEY_FILENAME).unwrap();
        assert_eq!(saved["client_id"], "00000000-0000-0000-0000-000000000001");
        assert_eq!(saved["client_key"], "dGVzdC1rZXktbWF0ZXJpYWw=");
    }

    /// The saved token names the ZeroKMS that would issue the client key, so
    /// one the trusted CTS did not issue must not be used to ask for it.
    #[tokio::test]
    async fn a_token_that_does_not_verify_is_not_used() {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/create-client");
            then.json(client_response_json());
        });
        let server = start_server(mocks).await;
        save_test_token(&store, &make_test_jwt(server.url("/")));

        let result = bind_client_device(&store).await;

        assert!(
            matches!(
                result,
                Err(DeviceClientError::Auth(AuthError::InvalidToken(_)))
            ),
            "got {result:?}"
        );
        let ws_store = store.workspace_store(TEST_WORKSPACE_ID).unwrap();
        assert!(!ws_store.exists(SECRET_KEY_FILENAME), "no key is saved");
    }

    /// The current session's token, saved so by a login, is used when genuine
    /// and reported as expired, not as forged, when it has lapsed.
    #[tokio::test]
    async fn a_token_that_verifies_is_used_until_it_expires() {
        use crate::test_support::signing::{claims, jwks, KEY_A};
        use cts_common::{CtsServiceDiscovery, ServiceDiscovery};

        let region = Region::new("eu-west-1.aws").unwrap();
        token_verifier::seed_shared_keys(region, &jwks(&[&KEY_A]));
        let issuer = CtsServiceDiscovery::endpoint(region).unwrap();
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());
        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/create-client");
            then.json(client_response_json());
        });
        let server = start_server(mocks).await;
        let mut claims = claims(issuer.as_str(), TEST_WORKSPACE_ID);
        claims["services"] = serde_json::json!({ "zerokms": server.url("/").to_string() });
        save_test_token(&store, &KEY_A.jwt(claims));
        let ws_store = store.workspace_store(TEST_WORKSPACE_ID).unwrap();
        let mut saved: Token = ws_store.load_profile().unwrap();
        let expires_at = std::mem::take(&mut saved.expires_at);
        ws_store.save_profile(&saved).unwrap();

        let result = bind_client_device(&store).await;
        assert!(
            matches!(
                result,
                Err(DeviceClientError::Auth(AuthError::TokenExpired(_)))
            ),
            "got {result:?}"
        );

        saved.expires_at = expires_at;
        ws_store.save_profile(&saved).unwrap();
        bind_client_device(&store).await.unwrap();
        assert!(ws_store.exists(SECRET_KEY_FILENAME));
    }

    #[tokio::test]
    async fn skips_when_secret_key_exists() {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());
        store.init_workspace(TEST_WORKSPACE_ID).unwrap();

        // Pre-populate secretkey.json in the workspace directory
        let ws_store = store.workspace_store(TEST_WORKSPACE_ID).unwrap();
        ws_store
            .save_with_mode(
                SECRET_KEY_FILENAME,
                &serde_json::json!({"client_id": "old", "client_key": "old"}),
                SECRET_KEY_MODE,
            )
            .unwrap();

        // No mock server needed — the HTTP call should never happen.
        bind_client_device_unverified(&store).await.unwrap();

        let saved: serde_json::Value = ws_store.load(SECRET_KEY_FILENAME).unwrap();
        assert_eq!(
            saved["client_id"], "old",
            "should not overwrite existing key"
        );
    }

    #[tokio::test]
    async fn no_op_on_conflict() {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());

        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/create-client");
            then.status(reqwest::StatusCode::CONFLICT)
                .json(serde_json::json!({"error": "conflict"}));
        });
        let server = start_server(mocks).await;

        let jwt = make_test_jwt(server.url("/"));
        save_test_token(&store, &jwt);

        bind_client_device_unverified(&store).await.unwrap();

        let ws_store = store.workspace_store(TEST_WORKSPACE_ID).unwrap();
        assert!(
            !ws_store.exists(SECRET_KEY_FILENAME),
            "should not write secret key on conflict"
        );
    }

    #[tokio::test]
    async fn returns_error_on_server_failure() {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::new(dir.path());

        let mut mocks = MockSet::new();
        mocks.mock(|when, then| {
            when.post().path("/create-client");
            then.status(reqwest::StatusCode::INTERNAL_SERVER_ERROR)
                .json(serde_json::json!({"error": "internal error"}));
        });
        let server = start_server(mocks).await;

        let jwt = make_test_jwt(server.url("/"));
        save_test_token(&store, &jwt);

        let err = bind_client_device_unverified(&store).await.unwrap_err();
        assert!(
            matches!(err, DeviceClientError::Server { status: 500, .. }),
            "expected Server error, got: {err:?}"
        );
    }
}
