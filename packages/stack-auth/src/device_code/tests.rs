use super::*;
use crate::error::RequestError;
use crate::transport::{HttpRequest, HttpResponse, HttpTransport};
use cts_common::Region;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::time::{Duration, Instant};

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
        &EncodingKey::from_secret(b"test-secret"),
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

/// A finite script: an unexpected or extra request fails immediately, even
/// if a regression removes every sleep from the polling loop. No real I/O
/// may run under the paused clock: it can jump to a deadline before a socket
/// response becomes ready (#2080).
struct Script {
    steps: Mutex<VecDeque<(&'static str, HttpResponse)>>,
    polls: Mutex<Vec<Instant>>,
    poll_delay: Duration,
}

impl Script {
    fn new(steps: impl IntoIterator<Item = (&'static str, HttpResponse)>) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(steps.into_iter().collect()),
            polls: Mutex::new(Vec::new()),
            poll_delay: Duration::ZERO,
        })
    }

    fn flow(code: serde_json::Value, polls: impl IntoIterator<Item = HttpResponse>) -> Arc<Self> {
        Self::new(
            std::iter::once(("/oauth/device/code", response(200, code))).chain(
                polls
                    .into_iter()
                    .map(|response| ("/oauth/device/token", response)),
            ),
        )
    }

    fn assert_polls(&self, started: Instant, seconds: &[u64]) {
        let actual: Vec<_> = self
            .polls
            .lock()
            .unwrap()
            .iter()
            .map(|at| at.duration_since(started))
            .collect();
        let expected: Vec<_> = seconds.iter().map(|&s| Duration::from_secs(s)).collect();
        assert_eq!(
            actual, expected,
            "polls must follow the protocol's intervals"
        );
        assert!(self.steps.lock().unwrap().is_empty(), "unused responses");
    }
}

impl HttpTransport for Script {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, RequestError> {
        let (path, response) = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request: the response script is exhausted");
        assert_eq!(request.method(), "POST");
        assert_eq!(request.url().path(), path);
        if path == "/oauth/device/token" {
            self.polls.lock().unwrap().push(Instant::now());
            if !self.poll_delay.is_zero() {
                tokio::time::sleep(self.poll_delay).await;
            }
        }
        Ok(response)
    }
}

fn response(status: u16, body: serde_json::Value) -> HttpResponse {
    HttpResponse::new(status, Vec::new(), serde_json::to_vec(&body).unwrap())
}

fn strategy_for(script: &Arc<Script>, dir: &TempDir) -> DeviceCodeStrategy {
    DeviceCodeStrategy::builder(Region::aws("ap-southeast-2").unwrap(), "cli")
        .base_url("https://cts.example.com/".parse().unwrap())
        .transport(script.clone())
        .profile_dir(dir.path())
        .build()
        .unwrap()
}

// ---- begin() tests ----

#[tokio::test]
async fn test_begin_returns_pending_device_code() {
    let dir = TempDir::new().unwrap();
    let script = Script::flow(device_code_json(), []);

    let pending = strategy_for(&script, &dir).begin().await.unwrap();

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
    let script = Script::new([(
        "/oauth/device/code",
        response(400, error_json("invalid_client")),
    )]);

    let err = strategy_for(&script, &dir).begin().await.unwrap_err();

    assert!(matches!(err, AuthError::InvalidClient(_)));
}

#[tokio::test]
async fn test_begin_server_error() {
    let dir = TempDir::new().unwrap();
    let script = Script::new([(
        "/oauth/device/code",
        response(400, error_json("server_error")),
    )]);

    let err = strategy_for(&script, &dir).begin().await.unwrap_err();

    assert!(
        matches!(&err, AuthError::Server(crate::error::ServerError(desc)) if desc == "server_error occurred")
    );
}

// ---- poll_for_token() tests ----

/// Helper: calls begin() against the in-process script,
/// then returns the PendingDeviceCode ready for polling.
async fn begin_pending(script: &Arc<Script>, dir: &TempDir) -> PendingDeviceCode {
    strategy_for(script, dir).begin().await.unwrap()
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
    let script = Script::flow(device_code_json(), []);
    let pending = begin_pending(&script, &dir).await;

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
    let code = device_code_json();
    let script = Script::flow(code, [response(200, token_json())]);

    let token = begin_pending(&script, &dir)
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

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_access_denied() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(code, [response(400, error_json("access_denied"))]);

    let err = begin_pending(&script, &dir)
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
    let code = device_code_json();
    let script = Script::flow(
        code,
        [response(
            402,
            serde_json::json!({
                "error": "access_denied",
                "cs_code": "USAGE_LIMIT_EXCEEDED",
                "error_description": "Workspace has exceeded its usage limit",
            }),
        )],
    );

    let err = begin_pending(&script, &dir)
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
    let code = device_code_json();
    let script = Script::flow(code, [HttpResponse::new(402, Vec::new(), Vec::new())]);

    let err = begin_pending(&script, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(
        matches!(err, AuthError::UsageLimitExceeded(_)),
        "expected a usage limit, got {err:?}",
    );
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_expired_token() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(code, [response(400, error_json("expired_token"))]);

    let err = begin_pending(&script, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_invalid_grant() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(code, [response(400, error_json("invalid_grant"))]);

    let err = begin_pending(&script, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::InvalidGrant(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_invalid_client() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(code, [response(400, error_json("invalid_client"))]);

    let err = begin_pending(&script, &dir)
        .await
        .poll_for_token()
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::InvalidClient(_)));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_unknown_error() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(code, [response(400, error_json("something_unexpected"))]);

    let err = begin_pending(&script, &dir)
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
    let script = Script::flow(
        device_code_json(),
        [
            response(400, error_json("authorization_pending")),
            response(400, error_json("authorization_pending")),
            response(200, token_json()),
        ],
    );
    let pending = begin_pending(&script, &dir).await;
    let started = Instant::now();
    let token = pending.poll_for_token().await.unwrap();
    assert_eq!(token.token_type(), "Bearer");
    assert!(token.workspace_id().is_ok());
    script.assert_polls(started, &[0, 5, 10]);
    assert_eq!(started.elapsed(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn test_poll_for_token_slow_down_then_success() {
    let dir = TempDir::new().unwrap();
    let script = Script::flow(
        device_code_json(),
        [
            response(400, error_json("slow_down")),
            response(400, error_json("authorization_pending")),
            response(400, error_json("slow_down")),
            response(200, token_json()),
        ],
    );
    let pending = begin_pending(&script, &dir).await;
    let started = Instant::now();
    let token = pending.poll_for_token().await.unwrap();
    assert_eq!(token.token_type(), "Bearer");
    assert!(token.workspace_id().is_ok());
    script.assert_polls(started, &[0, 10, 20, 35]);
    assert_eq!(started.elapsed(), Duration::from_secs(35));
}

/// Proves that `slow_down` increases the poll interval: with a short
/// `expires_in`, the increased interval pushes the next poll past the
/// deadline, causing a `TokenExpired` error.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_slow_down_increases_interval() {
    let dir = TempDir::new().unwrap();
    let script = Script::flow(
        device_code_json_expiring_in(12),
        (0..2).map(|_| response(400, error_json("slow_down"))),
    );
    let pending = begin_pending(&script, &dir).await;
    let started = Instant::now();
    let err = pending.poll_for_token().await.unwrap_err();
    assert!(matches!(err, AuthError::TokenExpired(_)));
    // Poll at 0, then 10. The next interval is 15, but expiry is at 12.
    script.assert_polls(started, &[0, 10]);
    assert_eq!(started.elapsed(), Duration::from_secs(12));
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
    let code = device_code_json_expiring_in(u64::MAX);

    let script = Script::flow(code, [response(200, token_json())]);

    let pending = begin_pending(&script, &dir).await;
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
    let code = device_code_json_expiring_in(u64::MAX);

    let script = Script::flow(
        code,
        (0..720).map(|_| response(400, error_json("authorization_pending"))),
    );
    let pending = begin_pending(&script, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(MAX_DEVICE_CODE_LIFETIME_SECS)
    );
    script.assert_polls(started, &(0..720).map(|n| n * 5).collect::<Vec<_>>());
}

/// The lifetime runs from when the code was received, not from when
/// polling starts: a caller that waits past it gets no fresh window.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_counts_the_lifetime_from_begin() {
    let dir = TempDir::new().unwrap();
    let script = Script::flow(device_code_json_expiring_in(900), []);
    let pending = begin_pending(&script, &dir).await;

    tokio::time::advance(tokio::time::Duration::from_secs(901)).await;
    let started = tokio::time::Instant::now();
    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(
        started.elapsed().as_secs(),
        0,
        "an already-expired code must not be polled for another window"
    );
    script.assert_polls(started, &[]);
}

/// Polling stops at the deadline itself, not at the first poll after it.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_does_not_sleep_past_the_deadline() {
    let dir = TempDir::new().unwrap();
    // Polls at T=0 and T=5; the next would be T=10, past the 7s deadline.
    let script = Script::flow(
        device_code_json_expiring_in(7),
        (0..2).map(|_| response(400, error_json("authorization_pending"))),
    );
    let pending = begin_pending(&script, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(
        started.elapsed().as_secs(),
        7,
        "polling should stop at the deadline, not sleep past it"
    );
    script.assert_polls(started, &[0, 5]);
}

/// Polling waits the interval between requests: the server allows exactly
/// the polls that fit before the deadline, so one more fails the test.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_waits_the_interval_between_polls() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json_expiring_in(12);

    // Polls at T=0, 5 and 10; the next would be T=15, past the deadline.
    let script = Script::flow(
        code,
        (0..3).map(|_| response(400, error_json("authorization_pending"))),
    );
    let pending = begin_pending(&script, &dir).await;
    let started = tokio::time::Instant::now();

    let err = pending.poll_for_token().await.unwrap_err();

    assert!(
        matches!(err, AuthError::TokenExpired(_)),
        "expected the deadline to end polling after three polls, got {err:?}"
    );
    assert_eq!(started.elapsed().as_secs(), 12);
    script.assert_polls(started, &[0, 5, 10]);
}

/// A server-supplied token lifetime past the cap is clamped on the
/// device-code path too, rather than wrapping `now + expires_in` to a
/// timestamp in the past.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_clamps_an_oversized_token_lifetime() {
    let dir = TempDir::new().unwrap();
    let code = device_code_json();
    let script = Script::flow(
        code,
        [response(
            200,
            serde_json::json!({
                "access_token": test_access_token(),
                "token_type": "Bearer",
                "expires_in": u64::MAX
            }),
        )],
    );

    let token = begin_pending(&script, &dir)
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
    let script = Script::flow(device_code_json(), []);

    let pending = begin_pending(&script, &dir).await;
    let debug = format!("{:?}", pending);

    assert!(
        !debug.contains("test_device_code"),
        "PendingDeviceCode Debug should not contain the device code, got: {debug}"
    );
}

/// The device-code start and the token poll both go to CTS, whose edge
/// refuses a request without a `user-agent` it accepts: each names the crate.
/// The mocks answer only a request that carries it.
#[tokio::test]
async fn device_code_requests_identify_the_crate() {
    use mocktail::prelude::*;
    let user_agent = format!(
        "stack-auth/{} ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    let mut mocks = MockSet::new();
    let code_agent = user_agent.clone();
    mocks.mock(move |when, then| {
        when.post()
            .path("/oauth/device/code")
            .header("user-agent", code_agent)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::bytes("client_id=cli"));
        then.json(device_code_json());
    });
    mocks.mock_with_options(1, Some(1), |when, then| {
        when.post().path("/oauth/device/token");
        then.bad_request().json(error_json("authorization_pending"));
    });
    mocks.mock_with_options(2, Some(1), move |when, then| {
        when.post()
            .path("/oauth/device/token")
            .header("user-agent", user_agent)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::bytes("client_id=cli&device_code=test_device_code&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"));
        then.json(token_json());
    });
    let server = MockServer::new_http("stack-auth-device-code").with_mocks(mocks);
    server.start().await.unwrap();
    let dir = TempDir::new().unwrap();
    let strategy = DeviceCodeStrategy::builder(Region::aws("ap-southeast-2").unwrap(), "cli")
        .base_url(server.url(""))
        .profile_dir(dir.path())
        .build()
        .unwrap();
    let mut pending = strategy.begin().await.unwrap();
    pending.poll_interval = Duration::from_millis(1);
    let token = pending.poll_for_token().await.unwrap();

    assert_eq!(token.token_type(), "Bearer");
}

/// A response still in flight at expiry must be dropped without persisting
/// its token, even if it would eventually be successful.
#[tokio::test(start_paused = true)]
async fn test_poll_for_token_cancels_a_request_at_the_deadline() {
    let dir = TempDir::new().unwrap();
    let mut script = Script::flow(
        device_code_json_expiring_in(7),
        [response(200, token_json())],
    );
    Arc::get_mut(&mut script).unwrap().poll_delay = Duration::from_secs(8);
    let pending = begin_pending(&script, &dir).await;
    let started = Instant::now();
    let err = pending.poll_for_token().await.unwrap_err();
    assert!(matches!(err, AuthError::TokenExpired(_)));
    assert_eq!(started.elapsed(), Duration::from_secs(7));
    script.assert_polls(started, &[0]);
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "a response past the deadline must not save a profile"
    );
}
