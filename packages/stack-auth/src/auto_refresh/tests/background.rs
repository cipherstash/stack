//! Refresh ahead of expiry, off the caller's path, and backoff after a
//! failure. Time is Tokio's paused clock, so every wait is virtual.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::clock::Clock;
use crate::{AuthError, SecretToken};
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout, Instant};

/// "Now" from Tokio's clock, so a paused runtime moves the engine's time
/// with every virtual sleep.
struct TokioClock(Instant);

impl Clock for TokioClock {
    fn now_unix_secs(&self) -> u64 {
        1_000_000 + self.0.elapsed().as_secs()
    }
}

fn clock() -> SharedClock {
    Arc::new(TokioClock(Instant::now()))
}

fn token(access: &str, expires_at: u64) -> Token {
    Token {
        access_token: SecretToken::new(access),
        refresh_token: None,
        token_type: "Bearer".into(),
        expires_at,
        region: None,
        client_id: None,
        device_instance_id: None,
        federated_from: None,
    }
}

/// An issuer that answers with a new token valid for `lifetime` seconds,
/// fails the first `failures` exchanges, and holds each exchange until the
/// test opens `gate` (when `gated`).
struct Issuer {
    calls: AtomicUsize,
    failures: AtomicUsize,
    gated: bool,
    gate: Semaphore,
    lifetime: u64,
    attempts: StdMutex<Vec<u64>>,
}

impl Issuer {
    fn new(failures: usize, gated: bool) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            failures: AtomicUsize::new(failures),
            gated,
            gate: Semaphore::new(0),
            lifetime: 900,
            attempts: StdMutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

struct IssuerRefresher {
    issuer: Arc<Issuer>,
    clock: SharedClock,
}

impl Refresher for IssuerRefresher {
    type Credential = ();

    fn save(&self, _: &Token) {}

    fn try_credential(&self, _: Option<&mut Token>) -> Option<()> {
        Some(())
    }

    fn restore(&self, _: &mut Token, _: ()) {}

    async fn refresh(&self, _: &()) -> Result<Token, AuthError> {
        let issuer = &self.issuer;
        let call = issuer.calls.fetch_add(1, Ordering::SeqCst) + 1;
        issuer
            .attempts
            .lock()
            .unwrap()
            .push(self.clock.now_unix_secs());
        if issuer.gated {
            issuer.gate.acquire().await.unwrap().forget();
        }
        if issuer
            .failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(crate::error::ServerError("injected failure".into()).into());
        }
        Ok(token(
            &format!("issued-{call}"),
            self.clock.now_unix_secs() + issuer.lifetime,
        ))
    }
}

fn strategy(
    issuer: &Arc<Issuer>,
    clock: &SharedClock,
    current: Option<Token>,
) -> AutoRefresh<IssuerRefresher> {
    AutoRefresh::new(
        IssuerRefresher {
            issuer: Arc::clone(issuer),
            clock: Arc::clone(clock),
        },
        NoStore,
        current,
        Arc::clone(clock),
    )
}

/// A token 60 seconds from expiry is inside the refresh window and still
/// works. The caller gets it at once: it neither starts nor waits for the
/// refresh, which runs in the background.
#[tokio::test(start_paused = true)]
async fn a_caller_with_a_valid_token_does_not_wait_for_its_refresh() {
    let clock = clock();
    let issuer = Issuer::new(0, true);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 60)));

    let got = timeout(Duration::from_secs(5), strategy.get_token())
        .await
        .expect("the caller waited for a refresh its valid token did not need")
        .unwrap();
    assert_eq!(got.as_str(), "current");

    // The refresh runs without any caller waiting on it, half way through
    // the token's remaining life.
    issuer.gate.add_permits(1);
    timeout(Duration::from_secs(35), async {
        while strategy
            .shared
            .state
            .lock()
            .await
            .token
            .as_ref()
            .unwrap()
            .access_token()
            .as_str()
            == "current"
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the background refresh did not install a new token");
    assert_eq!(issuer.calls(), 1, "one refresh, not one per caller");
}

/// After a refresh fails and the token has expired, a caller fails at once
/// with that refresh's error. It does not start an exchange of its own
/// while the refresh backs off.
#[tokio::test(start_paused = true)]
async fn an_expired_token_fails_fast_while_refreshes_back_off() {
    let clock = clock();
    let issuer = Issuer::new(usize::MAX, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("expired", now - 1)));

    let first = strategy.get_token().await.unwrap_err();
    assert!(
        matches!(first, AutoRefreshError::Auth(AuthError::Server(_))),
        "{first:?}"
    );
    assert_eq!(issuer.calls(), 1);

    for _ in 0..10 {
        let again = strategy.get_token().await.unwrap_err();
        assert!(
            matches!(again, AutoRefreshError::Auth(AuthError::Server(_))),
            "a caller during the backoff gets the last refresh error, not {again:?}"
        );
    }
    assert_eq!(
        issuer.calls(),
        1,
        "callers during the backoff started exchanges of their own"
    );
}

/// A token in use is refreshed before it expires, with no caller asking.
#[tokio::test(start_paused = true)]
async fn a_token_in_use_is_refreshed_before_it_expires() {
    let clock = clock();
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));

    assert_eq!(strategy.get_token().await.unwrap().as_str(), "current");
    sleep(Duration::from_secs(899)).await;

    assert_eq!(
        issuer.calls(),
        1,
        "nothing refreshed the token before it expired"
    );
    let refreshed_at = issuer.attempts.lock().unwrap()[0];
    // 90 s is the expiry leeway: a call inside it would refresh anyway.
    assert!(
        refreshed_at < now + 900 - 90,
        "the refresh ran at {} s, inside the 90 s leeway",
        refreshed_at - now
    );
    assert_eq!(strategy.get_token().await.unwrap().as_str(), "issued-1");
}

/// A token nobody has asked for since its last refresh is not refreshed
/// again, so an idle process does not call the issuer forever.
#[tokio::test(start_paused = true)]
async fn an_idle_strategy_stops_refreshing() {
    let clock = clock();
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));

    strategy.get_token().await.unwrap();
    sleep(Duration::from_secs(900)).await;
    assert_eq!(
        issuer.calls(),
        1,
        "the token in use was not refreshed ahead"
    );
    sleep(Duration::from_secs(10 * 900)).await;
    assert_eq!(issuer.calls(), 1, "an idle strategy kept refreshing");

    // A caller wakes it again, and its token is refreshed ahead once more.
    strategy.get_token().await.unwrap();
    sleep(Duration::from_secs(900)).await;
    assert_eq!(issuer.calls(), 2);
}

/// A failed refresh is retried with growing gaps while the token is in use,
/// and a success before expiry leaves callers none the wiser.
#[tokio::test(start_paused = true)]
async fn a_failed_refresh_is_retried_with_backoff() {
    let clock = clock();
    let issuer = Issuer::new(3, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));

    // A call every second keeps the token in use, so only the backoff
    // spaces the retries.
    for _ in 0..900 {
        assert!(strategy.get_token().await.is_ok());
        sleep(Duration::from_secs(1)).await;
    }

    let attempts = issuer.attempts.lock().unwrap().clone();
    assert_eq!(attempts.len(), 4, "attempts at {attempts:?}");
    let gaps: Vec<u64> = attempts.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps.iter().all(|&gap| gap >= 1), "no backoff: {gaps:?}");
    assert!(gaps[2] > gaps[0], "the backoff did not grow: {gaps:?}");
    assert_eq!(strategy.get_token().await.unwrap().as_str(), "issued-4");
}

/// Dropping the strategy stops its background refresh: nothing outlives it.
#[tokio::test(start_paused = true)]
async fn dropping_the_strategy_stops_its_background_refresh() {
    let clock = clock();
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));
    strategy.get_token().await.unwrap();
    // Used again, so the task sleeps until the refresh is due, minutes away.
    strategy.get_token().await.unwrap();

    drop(strategy);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(
        Arc::strong_count(&issuer),
        1,
        "something still holds the dropped strategy's refresher"
    );
    sleep(Duration::from_secs(10 * 900)).await;
    assert_eq!(issuer.calls(), 0);
}

/// A runtime that ends takes the background task with it; a call on the
/// next runtime starts another, rather than the strategy believing one
/// still runs.
#[test]
fn a_call_on_a_new_runtime_starts_a_new_background_task() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let clock: SharedClock = Arc::new(crate::clock::SystemClock);
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));

    let first = runtime();
    first.block_on(strategy.get_token()).unwrap();
    assert_eq!(strategy.drivers_attached(), 1);
    drop(first);
    assert_eq!(
        strategy.drivers_attached(),
        0,
        "the task ended with its runtime"
    );

    let second = runtime();
    second.block_on(strategy.get_token()).unwrap();
    assert_eq!(
        strategy.drivers_attached(),
        1,
        "the next call started another"
    );
}

/// A host's driver shows nothing of the strategy it drives.
#[test]
fn a_refresh_driver_debugs_opaquely() {
    let clock = Arc::new(crate::clock::SystemClock) as SharedClock;
    let issuer = Issuer::new(0, false);
    let strategy = strategy(&issuer, &clock, None);
    assert_eq!(
        format!("{:?}", strategy.drive_refresh()),
        "RefreshDriver { .. }"
    );
}

/// Dropping the strategy wakes its background task, which ends at once
/// rather than when its refresh would have been due, minutes later. On the
/// wall clock: a paused one would move to that time as soon as the test
/// waited.
#[tokio::test]
async fn dropping_the_strategy_ends_its_background_task_at_once() {
    let clock: SharedClock = Arc::new(crate::clock::SystemClock);
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));
    strategy.get_token().await.unwrap();
    strategy.get_token().await.unwrap();
    let control = Arc::clone(&strategy.shared.driver);
    assert_eq!(control.attached.load(Ordering::Acquire), 1);
    // Let the task run until it sleeps on the refresh's due time.
    tokio::time::sleep(Duration::from_millis(50)).await;

    drop(strategy);
    timeout(Duration::from_secs(5), async {
        while control.attached.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the background task outlived its strategy");
}

/// The task sleeps until the refresh it read was due. A refresh made
/// meanwhile, by a host's `refresh_now` here, moves the plan on, and the
/// task does not repeat it when the old time comes.
#[tokio::test(start_paused = true)]
async fn a_refresh_made_before_the_task_wakes_is_not_repeated() {
    let clock = clock();
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));
    strategy.get_token().await.unwrap();
    strategy.get_token().await.unwrap();

    sleep(Duration::from_secs(600)).await;
    strategy.refresh_now().await.unwrap();
    assert_eq!(issuer.calls(), 1);

    sleep(Duration::from_secs(300)).await;
    assert_eq!(
        issuer.calls(),
        1,
        "the task refreshed again at its old time"
    );
}

/// A refresher whose every exchange fails with the error `fail` makes.
struct FailingRefresher(fn() -> AuthError);

impl Refresher for FailingRefresher {
    type Credential = ();

    fn save(&self, _: &Token) {}

    fn try_credential(&self, _: Option<&mut Token>) -> Option<()> {
        Some(())
    }

    fn restore(&self, _: &mut Token, _: ()) {}

    async fn refresh(&self, _: &()) -> Result<Token, AuthError> {
        Err((self.0)())
    }
}

/// Errors a refresh can fail with, one of each kind that wraps more than
/// a fixed message.
fn refresh_failures() -> Vec<fn() -> AuthError> {
    vec![
        || crate::error::RequestError(Box::new(std::io::Error::other("connection refused"))).into(),
        || crate::error::InternalError("poisoned".into()).into(),
        || crate::error::InvalidToken("malformed".into()).into(),
        || {
            crate::error::StoreError(stack_profile::ProfileError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )))
            .into()
        },
        || {
            crate::error::WorkspaceMismatch {
                expected_workspace: "ZVATKW3VHMFG27DY".parse().unwrap(),
                token_workspace: "AAAAAAAAAAAAAAAA".parse().unwrap(),
            }
            .into()
        },
    ]
}

fn assert_same_error(replayed: &AuthError, original: &AuthError) {
    use miette::Diagnostic;
    assert_eq!(replayed.error_code(), original.error_code(), "{replayed:?}");
    assert_eq!(replayed.to_string(), original.to_string());
    assert_eq!(
        replayed.code().map(|c| c.to_string()),
        original.code().map(|c| c.to_string())
    );
    assert_eq!(replayed.is_retryable(), original.is_retryable());
}

/// While a failed refresh backs off, a caller with an expired token gets
/// that refresh's error again. The replay is the same kind of error: a
/// transport failure stays one, so a caller that retries on it still does.
#[tokio::test(start_paused = true)]
async fn a_replayed_refresh_error_keeps_its_kind() {
    for fail in refresh_failures() {
        let clock = clock();
        let now = clock.now_unix_secs();
        let strategy = AutoRefresh::new(
            FailingRefresher(fail),
            NoStore,
            Some(token("expired", now - 1)),
            Arc::clone(&clock),
        );
        let original = fail();
        let Err(AutoRefreshError::Auth(first)) = strategy.get_token().await else {
            panic!("the first caller did not get the refresh's error");
        };
        assert_same_error(&first, &original);
        let Err(AutoRefreshError::Auth(again)) = strategy.get_token().await else {
            panic!("a caller during the backoff did not get the refresh's error");
        };
        assert_same_error(&again, &original);
    }
}

/// `refresh_now` reports its own attempt's error, of the same kind, even
/// when the cached token still works.
#[tokio::test(start_paused = true)]
async fn refresh_now_reports_its_own_error() {
    for fail in refresh_failures() {
        let clock = clock();
        let now = clock.now_unix_secs();
        let strategy = AutoRefresh::new(
            FailingRefresher(fail),
            NoStore,
            Some(token("current", now + 600)),
            Arc::clone(&clock),
        );
        let Err(AutoRefreshError::Auth(err)) = strategy.refresh_now().await else {
            panic!("refresh_now did not report the failure");
        };
        assert_same_error(&err, &fail());
    }
}

/// A refresher that fails with a server fault after a second of
/// (virtual) time.
struct SlowFailingRefresher;

impl Refresher for SlowFailingRefresher {
    type Credential = ();

    fn save(&self, _: &Token) {}

    fn try_credential(&self, _: Option<&mut Token>) -> Option<()> {
        Some(())
    }

    fn restore(&self, _: &mut Token, _: ()) {}

    async fn refresh(&self, _: &()) -> Result<Token, AuthError> {
        sleep(Duration::from_secs(1)).await;
        Err(crate::error::ServerError("injected failure".into()).into())
    }
}

/// A refresh that fails just as the cached token expires leaves the caller
/// nothing to use: it gets the refresh's error, not the expired token.
#[tokio::test(start_paused = true)]
async fn a_refresh_that_fails_as_the_token_expires_reports_its_error() {
    let clock = clock();
    let now = clock.now_unix_secs();
    let strategy = AutoRefresh::new(
        SlowFailingRefresher,
        NoStore,
        Some(token("current", now + 1)),
        Arc::clone(&clock),
    )
    .refreshed_by_calls();
    let result = strategy.get_token().await;
    assert!(
        matches!(result, Err(AutoRefreshError::Auth(AuthError::Server(_)))),
        "{:?}",
        result.map(|token| token.as_str().to_owned())
    );
}
