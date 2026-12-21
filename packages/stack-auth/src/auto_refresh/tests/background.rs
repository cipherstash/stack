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

/// A seed for the refresh plan of a token that expires at `expires_at`,
/// observed at `now`, whose refresh is then due `ahead` seconds before
/// expiry.
fn seed_for(expires_at: u64, now: u64, ahead: u64) -> u64 {
    (0..10_000)
        .find(|&seed| {
            let mut plan = RefreshSchedule::with_seed(seed);
            plan.observe(&token("t", expires_at), now);
            let _ = plan.used();
            plan.next() == NextRefresh::At(expires_at - ahead)
        })
        .expect("a seed for that jitter")
}

/// A token in use is refreshed before it expires, with no caller asking.
/// The refresh is due 90 to 120 seconds before expiry, whatever the
/// jitter: at the latest, when the 90-second leeway starts. The plan is
/// seeded for each end of that window, so the test does not depend on
/// chance.
#[tokio::test(start_paused = true)]
async fn a_token_in_use_is_refreshed_before_it_expires() {
    for ahead in [
        crate::REFRESH_AHEAD_SECS - crate::REFRESH_JITTER_SECS,
        crate::REFRESH_AHEAD_SECS,
    ] {
        let clock = clock();
        let issuer = Issuer::new(0, false);
        let now = clock.now_unix_secs();
        let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));
        strategy.shared.state.try_lock().unwrap().schedule =
            RefreshSchedule::with_seed(seed_for(now + 900, now, ahead));

        assert_eq!(strategy.get_token().await.unwrap().as_str(), "current");
        sleep(Duration::from_secs(899)).await;

        assert_eq!(
            issuer.calls(),
            1,
            "nothing refreshed the token before it expired"
        );
        let refreshed_at = issuer.attempts.lock().unwrap()[0];
        assert_eq!(
            refreshed_at,
            now + 900 - ahead,
            "the refresh ran at {} s, not {ahead} s before expiry",
            refreshed_at - now
        );
        assert_eq!(strategy.get_token().await.unwrap().as_str(), "issued-1");
    }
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

/// A failed explicit refresh must not leave an overlong stored token usable.
/// A token at the lifetime cap remains a valid fallback during the backoff.
#[tokio::test(start_paused = true)]
async fn refresh_now_distrusts_overlong_stored_tokens_after_failure() {
    let clock = clock();
    let cap = clock.now_unix_secs() + crate::token::MAX_TOKEN_LIFETIME_SECS;
    for expires_at in [cap, cap + 1, u64::MAX] {
        let issuer = Issuer::new(1, false);
        let store = crate::InMemoryTokenStore::new();
        store.save(&token("stored", expires_at)).await;
        let strategy = AutoRefresh::new(
            IssuerRefresher {
                issuer: Arc::clone(&issuer),
                clock: Arc::clone(&clock),
            },
            store,
            None,
            Arc::clone(&clock),
        )
        .refreshed_by_calls();

        assert!(matches!(
            strategy.refresh_now().await,
            Err(AutoRefreshError::Auth(AuthError::Server(_)))
        ));
        let got = strategy.get_token().await;
        if expires_at == cap {
            assert_eq!(got.unwrap().as_str(), "stored");
        } else {
            assert!(
                matches!(got, Err(AutoRefreshError::Auth(AuthError::Server(_)))),
                "an overlong token must not be returned after a failed refresh"
            );
        }
        assert_eq!(issuer.calls(), 1, "calls must respect the refresh backoff");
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

/// After a quiet period, nothing has refreshed the token. A call that finds
/// it with less than the refresh floor left refreshes it, rather than get
/// back a token with 2 seconds to live.
#[tokio::test(start_paused = true)]
async fn a_call_under_the_floor_after_a_quiet_period_refreshes() {
    let clock = clock();
    let issuer = Issuer::new(0, false);
    let now = clock.now_unix_secs();
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 900)));

    // One use: the token is refreshed ahead once. The plan is then idle
    // until the next call.
    strategy.get_token().await.unwrap();
    sleep(Duration::from_secs(900)).await;
    assert_eq!(issuer.calls(), 1);
    let issued_1_expires = issuer.attempts.lock().unwrap()[0] + 900;
    let left = issued_1_expires - clock.now_unix_secs();
    sleep(Duration::from_secs(left - 2)).await;
    assert_eq!(issuer.calls(), 1, "an idle strategy refreshed");

    let got = strategy.get_token().await.unwrap();
    assert_eq!(
        got.as_str(),
        "issued-2",
        "the call got the token with 2 s left"
    );
}

/// A current-thread runtime driven only by `block_on(get_token())` never
/// runs the background task: each call is ready at once. Under the floor a
/// call refreshes the token itself.
#[test]
fn a_block_on_caller_gets_a_fresh_token_under_the_floor() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let test_clock = crate::clock::TestClock::new(1_000_000);
    let clock = test_clock.shared();
    let issuer = Issuer::new(0, false);
    let strategy = strategy(&issuer, &clock, Some(token("current", 1_000_000 + 900)));
    assert_eq!(strategy.refresh_floor(), crate::REFRESH_FLOOR_SECS);

    for _ in 0..3 {
        let got = runtime.block_on(strategy.get_token()).unwrap();
        assert_eq!(got.as_str(), "current");
    }
    // Inside the 90-second window, above the floor: the cached token.
    test_clock.set(1_000_000 + 900 - 60);
    let got = runtime.block_on(strategy.get_token()).unwrap();
    assert_eq!(got.as_str(), "current");
    assert_eq!(issuer.calls(), 0, "the background task never ran");
    // Under the floor: a fresh token.
    test_clock.set(1_000_000 + 900 - 10);
    let got = runtime.block_on(strategy.get_token()).unwrap();
    assert_eq!(got.as_str(), "issued-1");
}

/// A configured floor is the one applied. Under a 70-second floor, a token
/// with 60 seconds left is refreshed. Under a 10-second floor, a token with
/// 20 seconds left is not.
#[tokio::test(start_paused = true)]
async fn a_configured_floor_is_honoured() {
    let clock = clock();
    let now = clock.now_unix_secs();

    let issuer = Issuer::new(0, false);
    let higher = strategy(&issuer, &clock, Some(token("current", now + 60)));
    higher.set_refresh_floor(Duration::from_secs(70));
    assert_eq!(higher.get_token().await.unwrap().as_str(), "issued-1");

    let issuer = Issuer::new(0, true);
    let lower = strategy(&issuer, &clock, Some(token("current", now + 20)));
    lower.set_refresh_floor(Duration::from_secs(10));
    let got = timeout(Duration::from_secs(5), lower.get_token())
        .await
        .expect("the caller waited above its floor")
        .unwrap();
    assert_eq!(got.as_str(), "current");
}

/// A floor is whole seconds, rounded up. Zero turns it off, and a floor
/// longer than the 90-second refresh window acts as the window.
#[test]
fn a_floor_out_of_range_is_bounded() {
    let floor = |d| crate::auto_refresh::refresh_floor_secs(d);
    assert_eq!(floor(Duration::ZERO), 0);
    assert_eq!(floor(Duration::from_millis(1)), 1);
    assert_eq!(floor(Duration::from_millis(30_500)), 31);
    assert_eq!(floor(Duration::from_secs(90)), 90);
    assert_eq!(floor(Duration::from_secs(91)), 90);
    assert_eq!(floor(Duration::MAX), 90);
}

/// With the floor off, a call never waits while its token still works,
/// even with a second left.
#[tokio::test(start_paused = true)]
async fn a_zero_floor_never_makes_a_call_wait() {
    let clock = clock();
    let now = clock.now_unix_secs();
    let issuer = Issuer::new(0, true);
    let strategy = strategy(&issuer, &clock, Some(token("current", now + 1)));
    strategy.set_refresh_floor(Duration::ZERO);
    let got = timeout(Duration::from_secs(5), strategy.get_token())
        .await
        .expect("the caller waited with the floor off")
        .unwrap();
    assert_eq!(got.as_str(), "current");
}

/// Under the floor, a call waits for the refresh already running rather
/// than get back the old token.
#[tokio::test(start_paused = true)]
async fn a_call_under_the_floor_waits_for_the_refresh_in_flight() {
    let clock = clock();
    let now = clock.now_unix_secs();
    let issuer = Issuer::new(0, true);
    let strategy = Arc::new(strategy(&issuer, &clock, Some(token("current", now + 10))));
    let first = tokio::spawn({
        let strategy = Arc::clone(&strategy);
        async move { strategy.get_token().await.unwrap() }
    });
    // Let the first call start its refresh.
    refresh_started(&strategy).await;
    let second = tokio::spawn({
        let strategy = Arc::clone(&strategy);
        async move { strategy.get_token().await.unwrap() }
    });
    sleep(Duration::from_millis(100)).await;
    assert!(!second.is_finished(), "the second call got the old token");
    issuer.gate.add_permits(1);
    assert_eq!(first.await.unwrap().as_str(), "issued-1");
    assert_eq!(second.await.unwrap().as_str(), "issued-1");
    assert_eq!(issuer.calls(), 1);
}

/// A token that lasts 60 seconds, as a short-lived identity token can, is
/// inside the 90-second window from the moment it arrives. Its background
/// refresh is due half way through its life. With the default floor, that
/// is also when calls start refreshing. A call every second for ten
/// minutes never gets a token with less than the floor left. The token is
/// exchanged about once every 30 seconds, not once a call.
#[tokio::test(start_paused = true)]
async fn a_60_second_token_is_refreshed_about_once_every_30_seconds() {
    let clock = clock();
    let issuer = Arc::new(Issuer {
        calls: AtomicUsize::new(0),
        failures: AtomicUsize::new(0),
        gated: false,
        gate: Semaphore::new(0),
        lifetime: 60,
        attempts: StdMutex::new(Vec::new()),
    });
    let strategy = strategy(&issuer, &clock, None);

    for _ in 0..600 {
        let got = strategy.get_token().await.unwrap();
        let n: usize = got.as_str().trim_start_matches("issued-").parse().unwrap();
        let expires_at = issuer.attempts.lock().unwrap()[n - 1] + 60;
        let left = expires_at - clock.now_unix_secs();
        assert!(
            left >= crate::REFRESH_FLOOR_SECS,
            "a call got a token with {left} s left"
        );
        sleep(Duration::from_secs(1)).await;
    }
    let exchanges = issuer.calls();
    assert!(
        (19..=22).contains(&exchanges),
        "{exchanges} exchanges in 600 s"
    );
}

/// The floor applies only to a strategy with a background task or a host
/// driving its refresh. An engine refreshed by calls, as an OIDC engine
/// is, works as before. A call in the 90-second window refreshes, whatever
/// the floor. A call during that refresh gets the token while it still
/// works.
#[tokio::test(start_paused = true)]
async fn the_floor_does_not_change_an_engine_refreshed_by_calls() {
    let clock = clock();
    let now = clock.now_unix_secs();
    let issuer = Issuer::new(0, true);
    let strategy =
        Arc::new(strategy(&issuer, &clock, Some(token("current", now + 60))).refreshed_by_calls());
    let first = tokio::spawn({
        let strategy = Arc::clone(&strategy);
        async move { strategy.get_token().await.unwrap() }
    });
    refresh_started(&strategy).await;
    clock_forward_to(&clock, now + 50).await;
    let second = timeout(Duration::from_secs(1), strategy.get_token())
        .await
        .expect("a call during the refresh waited")
        .unwrap();
    assert_eq!(second.as_str(), "current");
    issuer.gate.add_permits(1);
    assert_eq!(first.await.unwrap().as_str(), "issued-1");
}

/// Sleep until `clock` reads `at`.
async fn clock_forward_to(clock: &SharedClock, at: u64) {
    let now = clock.now_unix_secs();
    sleep(Duration::from_secs(at.saturating_sub(now))).await;
}

/// Wait until a refresh of `strategy` is in flight. Fail after a second of
/// virtual time if none starts: a test whose call never refreshes then
/// fails rather than hangs.
async fn refresh_started<R, S>(strategy: &AutoRefresh<R, S>) {
    timeout(Duration::from_secs(1), async {
        while !strategy.shared.refresh_in_progress.load(Ordering::Acquire) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no refresh started");
}

/// A token with exactly the floor left is still above it: the call gets it
/// at once. One second less, and the call refreshes it.
#[tokio::test(start_paused = true)]
async fn a_token_exactly_at_the_floor_is_handed_out() {
    let clock = clock();
    let now = clock.now_unix_secs();
    let floor = crate::REFRESH_FLOOR_SECS;

    let issuer = Issuer::new(0, true);
    let at = strategy(&issuer, &clock, Some(token("current", now + floor)));
    let got = timeout(Duration::from_secs(1), at.get_token())
        .await
        .expect("the caller waited with exactly the floor left")
        .unwrap();
    assert_eq!(got.as_str(), "current");

    let issuer = Issuer::new(0, false);
    let under = strategy(&issuer, &clock, Some(token("current", now + floor - 1)));
    let got = timeout(Duration::from_secs(1), under.get_token())
        .await
        .expect("the refresh did not finish")
        .unwrap();
    assert_eq!(got.as_str(), "issued-1");
}
