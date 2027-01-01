use super::*;
use cts_common::Region;
use mocktail::prelude::*;
use mocktail::server::MockServerConfig;
use tempfile::TempDir;

use crate::error::RequestError;
use crate::transport::{HttpRequest, HttpResponse, HttpTransport};

fn device_code_json() -> serde_json::Value {
    serde_json::json!({
        "device_code": "test_device_code",
        "user_code": "ABCD-EFGH",
        "verification_uri": "http://example.com/activate",
        "verification_uri_complete": "http://example.com/activate?user_code=ABCD-EFGH",
        "expires_in": 900
    })
}

/// Build a valid JWT access token containing a workspace claim.
fn test_access_token() -> String {
    use jsonwebtoken::{encode, EncodingKey, Header};
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let claims = serde_json::json!({
        "iss": "https://cts.example.com/",
        "sub": "CS|test-user",
        "aud": "test-audience",
        "iat": now,
        "exp": now + 3600,
        "workspace": "ZVATKW3VHMFG27DY",
        "org_id": "org_test_default",
        "scope": "",
    });

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(b"test-secret").unwrap(),
    )
    .unwrap()
}

fn token_json() -> serde_json::Value {
    serde_json::json!({
        "access_token": test_access_token(),
        "token_type": "Bearer",
        "expires_in": 3600
    })
}

fn error_json(error: &str) -> serde_json::Value {
    serde_json::json!({
        "error": error,
        "error_description": format!("{error} occurred")
    })
}

fn mock_code_endpoint(mocks: &mut MockSet) {
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(device_code_json());
    });
}

/// The bundled transport, holding the paused clock still while a request is in
/// flight.
///
/// With `start_paused`, tokio jumps to the next timer whenever the runtime is
/// idle, and waiting on a real socket counts as idle. The next timer is then
/// the poll deadline, so a reply that is not instant is reported as an expired
/// code. tokio does not jump while a blocking task runs, so one runs for as
/// long as the request does. Sleeps between polls still skip ahead.
#[derive(Default)]
pub(super) struct ClockHoldingTransport(ReqwestTransport);

impl HttpTransport for ClockHoldingTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, RequestError> {
        let (release, held) = std::sync::mpsc::channel::<()>();
        // Ends when `release` is dropped, including if this future is.
        let hold = tokio::task::spawn_blocking(move || held.recv());
        let response = self.0.send(request).await;
        drop(release);
        let _ = hold.await;
        response
    }
}

/// Listen on loopback only. The default is every address, and macOS allows
/// that on a port another program already holds on 127.0.0.1. Requests then
/// reach that program, and the test hangs if it never answers. Asking for the
/// same address makes the bind fail, and mocktail tries another port.
fn loopback_only() -> MockServerConfig {
    MockServerConfig {
        listen_addr: std::net::Ipv4Addr::LOCALHOST.into(),
        ..Default::default()
    }
}

async fn start_server(mocks: MockSet) -> MockServer {
    let server = MockServer::new_http("stack-auth-test")
        .with_config(loopback_only())
        .with_mocks(mocks);
    server.start().await.unwrap();
    server
}

#[tokio::test]
async fn the_mock_server_refuses_a_port_in_use_on_loopback() {
    let bind = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    };
    let (mut taken, mut port) = bind();
    // The range below excludes its end, so it cannot hold the last port. Bind
    // again before the first listener closes, to get a different one.
    if port == u16::MAX {
        (taken, port) = bind();
    }
    let mut config = loopback_only();
    config.port_range_start = port;
    config.port_range_end = port + 1;
    let server = MockServer::new_http("stack-auth-test").with_config(config);

    assert!(
        server.start().await.is_err(),
        "the only port allowed is taken, so the server must not start"
    );
    drop(taken);
}

fn strategy_for(server: &MockServer, dir: &TempDir) -> DeviceCodeStrategy {
    DeviceCodeStrategy::builder(Region::aws("ap-southeast-2").unwrap(), "cli")
        .base_url(server.url(""))
        .profile_dir(dir.path())
        .skip_token_verification()
        .build()
        .unwrap()
}

// ---- begin() tests ----

#[tokio::test]
async fn test_begin_returns_pending_device_code() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    let server = start_server(mocks).await;

    let pending = strategy_for(&server, &dir).begin().await.unwrap();

    assert_eq!(pending.user_code(), "ABCD-EFGH");
    assert_eq!(pending.verification_uri(), "http://example.com/activate");
    assert_eq!(
        pending.verification_uri_complete(),
        "http://example.com/activate?user_code=ABCD-EFGH"
    );
    assert_eq!(pending.expires_in(), 900);
}

#[tokio::test]
async fn test_begin_invalid_client() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.bad_request().json(error_json("invalid_client"));
    });
    let server = start_server(mocks).await;

    let err = strategy_for(&server, &dir).begin().await.unwrap_err();

    assert!(matches!(err, AuthError::InvalidClient(_)));
}

#[tokio::test]
async fn test_begin_server_error() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.bad_request().json(error_json("server_error"));
    });
    let server = start_server(mocks).await;

    let err = strategy_for(&server, &dir).begin().await.unwrap_err();

    assert!(
        matches!(&err, AuthError::Server(crate::error::ServerError(desc)) if desc == "server_error occurred")
    );
}

// ---- poll_for_token() tests ----

/// Helper: calls begin() against a server that already has the code mock,
/// then returns the PendingDeviceCode ready for polling.
async fn begin_pending(server: &MockServer, dir: &TempDir) -> PendingDeviceCode {
    strategy_for(server, dir).begin().await.unwrap()
}

/// Stand in for the OS launcher only; `open_in_browser` itself is unchanged
/// between test and production builds. Thread-local expectations keep tests
/// independent even when run concurrently in one test binary.
pub(super) mod browser {
    use std::cell::RefCell;

    thread_local! {
        pub(super) static EXPECTED: RefCell<Option<(String, bool)>> = const { RefCell::new(None) };
    }

    pub(in crate::device_code) fn launch(uri: &str) -> std::io::Result<()> {
        let (expected, succeeds) = EXPECTED
            .with_borrow_mut(Option::take)
            .expect("unexpected browser launch");
        assert_eq!(uri, expected, "open the complete verification URI");
        if succeeds {
            Ok(())
        } else {
            Err(std::io::Error::other("browser launcher failed"))
        }
    }
}

#[tokio::test]
async fn opening_the_browser_reports_the_launchers_result() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;

    for succeeds in [true, false] {
        browser::EXPECTED.with_borrow_mut(|expected| {
            *expected = Some((
                "http://example.com/activate?user_code=ABCD-EFGH".to_string(),
                succeeds,
            ));
        });
        assert_eq!(
            pending.open_in_browser(),
            succeeds,
            "browser launch result should match launcher success={succeeds}"
        );
        browser::EXPECTED.with_borrow(|expected| {
            assert!(expected.is_none(), "the launcher must actually be called");
        });
    }
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_success() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.json(token_json());
    });
    let server = start_server(mocks).await;

    let token = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap();

    assert_eq!(token.token_type(), "Bearer");
    assert!(!token.is_expired());
    assert!((3598..=3600).contains(&token.expires_in()));
    assert_eq!(
        token.workspace_id().unwrap().as_str(),
        "ZVATKW3VHMFG27DY",
        "workspace ID should be extracted from the JWT"
    );

    // Verify the token was persisted to the workspace directory
    let store = ProfileStore::new(dir.path());
    assert_eq!(
        store.current_workspace().unwrap(),
        "ZVATKW3VHMFG27DY",
        "current workspace should be set after poll_for_token"
    );
}

/// A mock CTS's token is refused, and does not become the saved session.
#[tokio::test(start_paused = true)]
async fn a_login_whose_token_does_not_verify_saves_nothing() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.json(token_json());
    });
    let server = start_server(mocks).await;
    let strategy = DeviceCodeStrategy::builder(Region::aws("ap-southeast-2").unwrap(), "cli")
        .base_url(server.url(""))
        .profile_dir(dir.path())
        .build()
        .unwrap();

    let result = strategy.begin().await.unwrap().poll_for_token().await;

    assert!(
        matches!(result, Err(AuthError::InvalidToken(_))),
        "got {result:?}"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_login_whose_token_verifies_is_saved() {
    use crate::test_support::signing::{claims, jwks, KEY_A};
    use cts_common::{CtsServiceDiscovery, ServiceDiscovery};

    let region = Region::aws("eu-central-1").unwrap();
    crate::token_verifier::seed_shared_keys(region, &jwks(&[&KEY_A]));
    let issuer = CtsServiceDiscovery::endpoint(region).unwrap();
    let jwt = KEY_A.jwt(claims(issuer.as_str(), "ZVATKW3VHMFG27DY"));
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    let issued = jwt.clone();
    mocks.mock(move |when, then| {
        when.post().path("/oauth/device/token");
        then.json(serde_json::json!({
            "access_token": issued, "token_type": "Bearer", "expires_in": 3600
        }));
    });
    let server = start_server(mocks).await;
    let strategy = DeviceCodeStrategy::builder(region, "cli")
        .base_url(server.url(""))
        .profile_dir(dir.path())
        .build()
        .unwrap();

    let token = strategy.begin().await.unwrap().poll_for_token().await;

    assert_eq!(token.unwrap().access_token().as_str(), jwt);
    let store = ProfileStore::new(dir.path());
    let saved: Token = store
        .current_workspace_store()
        .unwrap()
        .load_profile()
        .unwrap();
    assert_eq!(saved.access_token().as_str(), jwt);
}

/// The device-code start and the token poll both go to CTS, whose edge
/// refuses a request without a `user-agent` it accepts: each names the crate.
/// The mocks answer only a request that carries it.
#[tokio::test(start_paused = true)]
async fn device_code_requests_identify_the_crate() {
    let user_agent = format!(
        "stack-auth/{} ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    let code_agent = user_agent.clone();
    mocks.mock(move |when, then| {
        when.post()
            .path("/oauth/device/code")
            .header("user-agent", code_agent);
        then.json(device_code_json());
    });
    mocks.mock(move |when, then| {
        when.post()
            .path("/oauth/device/token")
            .header("user-agent", user_agent);
        then.json(token_json());
    });
    let server = start_server(mocks).await;

    let token = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap();

    assert_eq!(token.token_type(), "Bearer");
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_access_denied() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("access_denied"));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::AccessDenied(_)));
}

/// CTS reports a usage limit on this endpoint as `access_denied` plus a
/// `cs_code`, because RFC 6749 §5.2 fixes the legal `error` values. Matching
/// on `error` alone told someone who was over their limit that they had been
/// denied access — the exact confusion the taxonomy exists to remove.
#[tokio::test(start_paused = true)]
async fn poll_reports_a_usage_limit_not_access_denied() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.status(reqwest::StatusCode::PAYMENT_REQUIRED)
            .json(serde_json::json!({
                "error": "access_denied",
                "cs_code": "USAGE_LIMIT_EXCEEDED",
                "error_description": "Workspace has exceeded its usage limit",
            }));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(
        matches!(err, AuthError::UsageLimitExceeded(_)),
        "expected a usage limit, got {err:?}",
    );
}

/// A 402 with no body at all used to surface as a reqwest decode error,
/// because the response was parsed as JSON before anything else looked at it.
#[tokio::test(start_paused = true)]
async fn poll_classifies_a_bodyless_402() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.status(reqwest::StatusCode::PAYMENT_REQUIRED);
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(
        matches!(err, AuthError::UsageLimitExceeded(_)),
        "expected a usage limit, got {err:?}",
    );
}

/// Answer one request with a bodyless 402 after a real delay. It runs on its
/// own thread, so the runtime under test is idle while it waits.
fn slow_bodyless_402(delay: std::time::Duration) -> Url {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).unwrap();
        std::thread::sleep(delay);
        stream
            .write_all(b"HTTP/1.1 402 Payment Required\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
        // Close only once the client has, so it never sees a reset.
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
    });
    Url::parse(&url).unwrap()
}

/// Paused time must not run on to the poll deadline while a request waits on
/// a real socket: a slow reply would then be reported as an expired code.
#[tokio::test(start_paused = true)]
async fn a_slow_reply_does_not_use_up_the_paused_clock() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    let server = start_server(mocks).await;
    let mut pending = begin_pending(&server, &dir).await;
    pending.token_url = slow_bodyless_402(std::time::Duration::from_millis(100));
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(
        matches!(err, AuthError::UsageLimitExceeded(_)),
        "expected the server's reply, got {err:?}",
    );
    assert_eq!(
        started.elapsed(),
        std::time::Duration::ZERO,
        "the paused clock moved while the request was in flight"
    );
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_expired_token() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("expired_token"));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_invalid_grant() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("invalid_grant"));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::InvalidGrant(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_invalid_client() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("invalid_client"));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::InvalidClient(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_unknown_error() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("something_unexpected"));
    });
    let server = start_server(mocks).await;

    let err = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(
        matches!(&err, AuthError::Server(crate::error::ServerError(desc)) if desc == "something_unexpected occurred")
    );
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_authorization_pending_then_success() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mock_token_errors(&mut mocks, "authorization_pending", 2);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;

    // Use tokio::join! so the swap future can borrow server.mocks() directly
    // (the shared RwLock) rather than cloning the MockSet.
    // Polls at T=0s and T=5s return "authorization_pending".
    // At T=6s the mock is swapped. Second poll at T=10s returns success.
    let (result, _) = tokio::join!(pending.poll_for_token(), async {
        tokio::time::sleep(tokio::time::Duration::from_secs(6)).await;
        server.mocks().clear();
        server.mocks().mock(|when, then| {
            when.post().path("/oauth/device/token");
            then.json(token_json());
        });
    });

    let token = result.unwrap();
    assert_eq!(token.token_type(), "Bearer");
    assert!(
        token.workspace_id().is_ok(),
        "token should contain a valid workspace claim"
    );
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_slow_down_then_success() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mock_token_errors(&mut mocks, "slow_down", 2);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;

    // First poll returns "slow_down", interval increases to 10s.
    // Swap the mock to return success before the second poll.
    let (result, _) = tokio::join!(pending.poll_for_token(), async {
        tokio::time::sleep(tokio::time::Duration::from_secs(6)).await;
        server.mocks().clear();
        server.mocks().mock(|when, then| {
            when.post().path("/oauth/device/token");
            then.json(token_json());
        });
    });

    let token = result.unwrap();
    assert_eq!(token.token_type(), "Bearer");
    assert!(
        token.workspace_id().is_ok(),
        "token should contain a valid workspace claim"
    );
}

/// Proves that `slow_down` increases the poll interval: with a short
/// `expires_in`, the increased interval pushes the next poll past the
/// deadline, causing a `TokenExpired` error.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_slow_down_increases_interval() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    // expires_in = 12: without slow_down, second poll at T=10 is within
    // the deadline. With slow_down, interval becomes 10s, so second poll
    // at T=15 exceeds the 12s deadline.
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(serde_json::json!({
            "device_code": "test_device_code",
            "user_code": "ABCD-EFGH",
            "verification_uri": "http://example.com/activate",
            "verification_uri_complete": "http://example.com/activate?user_code=ABCD-EFGH",
            "expires_in": 12
        }));
    });
    mock_token_errors(&mut mocks, "slow_down", 2);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
}

/// Answer the token endpoint with `error` for at most `polls` requests,
/// then with `access_denied`. A test whose server never stops answering
/// `authorization_pending` or `slow_down` would spin forever if polling
/// stopped waiting between requests (paused time only advances when the
/// runtime is idle); the cap turns that into a fast failure instead.
fn mock_token_errors(mocks: &mut MockSet, error: &'static str, polls: usize) {
    mocks.mock_with_options(1, Some(polls), move |when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json(error));
    });
    mocks.mock_with_options(2, None, |when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("access_denied"));
    });
}

fn device_code_json_expiring_in(expires_in: u64) -> serde_json::Value {
    let mut json = device_code_json();
    json["expires_in"] = expires_in.into();
    json
}

/// A server-supplied device-code lifetime past the cap is clamped, so the
/// poll deadline (`Instant::now() + expires_in`) cannot overflow and panic.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_clamps_an_oversized_device_code_lifetime() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(device_code_json_expiring_in(u64::MAX));
    });
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.json(token_json());
    });
    let server = start_server(mocks).await;

    let pending = begin_pending(&server, &dir).await;
    assert_eq!(
        pending.expires_in(),
        3_600,
        "an oversized device-code lifetime must be clamped to one hour"
    );

    let token = pending
        .poll_for_token()
        .await
        .expect("polling must not panic on an oversized device-code lifetime");
    assert!(!token.is_expired());
}

/// The clamped deadline is still enforced: once it passes, polling stops
/// with `TokenExpired` rather than running for as long as the server said.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_expires_at_the_clamped_deadline() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(device_code_json_expiring_in(u64::MAX));
    });
    mock_token_errors(&mut mocks, "authorization_pending", 721);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    let elapsed = started.elapsed().as_secs();
    assert!(
        (MAX_DEVICE_CODE_LIFETIME_SECS..MAX_DEVICE_CODE_LIFETIME_SECS + 10).contains(&elapsed),
        "polling should stop at the one-hour cap; stopped after {elapsed}s"
    );
}

fn mock_pending_for(mocks: &mut MockSet, expires_in: u64, polls: usize) {
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(device_code_json_expiring_in(expires_in));
    });
    mock_token_errors(mocks, "authorization_pending", polls);
}

/// The lifetime runs from when the code was received, not from when
/// polling starts: a caller that waits past it gets no fresh window.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_counts_the_lifetime_from_begin() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_pending_for(&mut mocks, 900, 1);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;

    tokio::time::advance(tokio::time::Duration::from_secs(901)).await;
    let started = tokio::time::Instant::now();
    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(
        started.elapsed().as_secs(),
        0,
        "an already-expired code must not be polled for another window"
    );
}

/// Polling stops at the deadline itself, not at the first poll after it.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_does_not_sleep_past_the_deadline() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    // Polls at T=0 and T=5; the next would be T=10, past the 7s deadline.
    mock_pending_for(&mut mocks, 7, 2);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(
        started.elapsed().as_secs(),
        7,
        "polling should stop at the deadline, not sleep past it"
    );
}

/// Polling waits the interval between requests: the server allows exactly
/// the polls that fit before the deadline, so one more fails the test.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_waits_the_interval_between_polls() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/code");
        then.json(device_code_json_expiring_in(12));
    });
    // Polls at T=0, 5 and 10; the next would be T=15, past the deadline.
    mock_token_errors(&mut mocks, "authorization_pending", 3);
    let server = start_server(mocks).await;
    let pending = begin_pending(&server, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(
        matches!(err, AuthError::TokenExpired(_)),
        "expected the deadline to end polling after three polls, got {err:?}"
    );
    assert_eq!(started.elapsed().as_secs(), 12);
}

/// A server-supplied token lifetime past the cap is clamped on the
/// device-code path too, rather than wrapping `now + expires_in` to a
/// timestamp in the past.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_clamps_an_oversized_token_lifetime() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    mocks.mock(|when, then| {
        when.post().path("/oauth/device/token");
        then.json(serde_json::json!({
            "access_token": test_access_token(),
            "token_type": "Bearer",
            "expires_in": u64::MAX
        }));
    });
    let server = start_server(mocks).await;

    let token = begin_pending(&server, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap();

    let max = crate::token::MAX_TOKEN_LIFETIME_SECS;
    assert!(!token.is_expired(), "the token must not wrap to expired");
    assert!(
        (max - 2..=max).contains(&token.expires_in()),
        "token lifetime should be clamped; got {}",
        token.expires_in()
    );
}

// ---- ensure_trailing_slash / URL join tests ----

#[test]
fn test_ensure_trailing_slash_adds_slash() {
    let url = Url::parse("http://localhost:3001").unwrap();
    let result = ensure_trailing_slash(url);
    assert_eq!(result.as_str(), "http://localhost:3001/");
}

#[test]
fn test_ensure_trailing_slash_preserves_existing() {
    let url = Url::parse("http://localhost:3001/").unwrap();
    let result = ensure_trailing_slash(url);
    assert_eq!(result.as_str(), "http://localhost:3001/");
}

#[test]
fn test_ensure_trailing_slash_with_path() {
    let url = Url::parse("http://localhost:3001/api/v1").unwrap();
    let result = ensure_trailing_slash(url);
    assert_eq!(result.as_str(), "http://localhost:3001/api/v1/");
}

#[test]
fn test_relative_join_preserves_base_path() {
    let base = ensure_trailing_slash(Url::parse("http://localhost:3001/api/v1").unwrap());
    let joined = base.join("oauth/device/code").unwrap();
    assert_eq!(
        joined.as_str(),
        "http://localhost:3001/api/v1/oauth/device/code"
    );
}

#[test]
fn test_relative_join_on_root_url() {
    let base = ensure_trailing_slash(Url::parse("http://localhost:3001").unwrap());
    let joined = base.join("oauth/device/code").unwrap();
    assert_eq!(joined.as_str(), "http://localhost:3001/oauth/device/code");
}

#[tokio::test]
async fn test_pending_device_code_debug_does_not_leak() {
    let dir = TempDir::new().unwrap();
    let mut mocks = MockSet::new();
    mock_code_endpoint(&mut mocks);
    let server = start_server(mocks).await;

    let pending = begin_pending(&server, &dir).await;
    let debug = format!("{:?}", pending);

    assert!(
        !debug.contains("test_device_code"),
        "PendingDeviceCode Debug should not contain the device code, got: {debug}"
    );
}
