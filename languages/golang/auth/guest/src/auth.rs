//! Auth strategies retained inside one credential guest instance. The Go
//! package constructs typed sources; this registry owns the Rust strategies
//! and their cached CTS tokens until a source or the guest is closed.
//!
//! A token fetch and a device session's refresh are step operations
//! ([`stack_guest_abi::step`]): each runs as a future that pauses at its
//! request to CTS and returns to the host, which performs the request and
//! resumes it. While one caller's exchange is in flight the guest is free,
//! so another caller gets the strategy's current token from `stack-auth`'s
//! own cache at once. A caller that finds no usable token while another
//! exchanges waits on that caller's lock inside `stack-auth`: its operation
//! parks, and the host resumes it once the exchange is done.
//!
//! Sound on wasm32 only: there `stack-auth` runs a refresh inline, in the
//! future the step loop polls. On a native target it spawns the refresh
//! onto a Tokio runtime, whose task the step loop does not poll, so its
//! request would be made outside a step. The functions that build
//! operations are reached only through the wasm32 `abi` exports.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use serde::Deserialize;
use stack_auth::Crn;
use stack_auth::{
    AccessKey, AccessKeyStrategy, AuthStrategy, DeviceSessionStrategy, NextRefresh,
    OidcFederationStrategy, RefreshDriver, RefreshSchedule, Token, REFRESH_FLOOR_SECS,
};
use stack_profile::ProfileStore;
use zeroize::Zeroizing;

use crate::host::{HostOidcProvider, WasiAuthTransport};
use stack_auth::AuthError;
use stack_guest_abi::last_error::{internal, malformed, out_of_order};
use stack_guest_abi::step::Operation;
use stack_guest_abi::value::HostValue;

use crate::status::{fail_auth, fail_profile, STATUS_AUTH_REFRESH_REQUIRED};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Config {
    AccessKey {
        crn: String,
        access_key: String,
        base_url: Option<String>,
        /// The host refreshes ahead of expiry ([`next_refresh`],
        /// [`refresh_ahead`]), so a call with a token that still works
        /// never does. Absent, calls refresh in the 90 seconds before
        /// expiry.
        #[serde(default)]
        refresh_ahead: bool,
        /// The refresh floor in seconds, while the host refreshes ahead. A
        /// call whose token has less left refreshes it first. Absent, it is
        /// stack-auth's default. See `auth.WithRefreshFloor`.
        refresh_floor_secs: Option<u64>,
    },
    Oidc {
        crn: String,
        provider: u32,
        base_url: Option<String>,
        /// How many distinct JWTs keep a CTS token; the strategy's default
        /// when absent. See `auth.WithCacheCapacity`.
        cache_capacity: Option<usize>,
    },
    DeviceSession {
        workspace_dir: String,
        base_url: Option<String>,
        /// As for an access key.
        #[serde(default)]
        refresh_ahead: bool,
        /// As for an access key.
        refresh_floor_secs: Option<u64>,
    },
}

enum Strategy {
    AccessKey {
        strategy: AccessKeyStrategy,
        /// Held when the host refreshes ahead of expiry: a call with a
        /// token that still works then never does.
        _driver: Option<RefreshDriver>,
    },
    Oidc(OidcFederationStrategy<HostOidcProvider>),
    // A device session is rebuilt for refresh only after Go has acquired the
    // cross-process lock. A fresh token can be read without the lock; keeping
    // a cached Token here would defeat the post-lock re-read on refresh.
    DeviceSession {
        workspace_dir: String,
        base_url: Option<url::Url>,
        /// stack-auth's refresh rule for the token in auth.json. Only the
        /// plan is kept, never the token.
        plan: RefCell<DevicePlan>,
    },
}

/// A device session's refresh plan, and the last refresh's error, replayed
/// to a caller whose token has expired while the refresh backs off.
#[derive(Default)]
struct DevicePlan {
    schedule: RefreshSchedule,
    /// Whether the host refreshes ahead of expiry.
    driven: bool,
    /// The refresh floor in seconds, while the host refreshes ahead.
    floor: u64,
    /// The error itself, so a replay reports the same status and detail.
    last_error: Option<AuthError>,
}

impl DevicePlan {
    /// Plan for the token in auth.json at `now`. A token with no refresh
    /// token cannot be refreshed, so no refresh is due for it.
    fn observe(&mut self, token: &Token, now: u64) {
        self.schedule.observe(token, now);
        if token.refresh_token().is_none() {
            self.schedule.cannot_refresh();
        }
    }
}

/// The time now, in seconds since the Unix epoch: the host's clock.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

thread_local! {
    /// Each strategy, shared with the operations paused on it: freeing one
    /// removes it here, and it is dropped, with its access key and cached
    /// tokens, when the last of those operations finishes or is aborted.
    static STRATEGIES: RefCell<HashMap<u32, Rc<Strategy>>> = RefCell::new(HashMap::new());
    static NEXT: Cell<u32> = const { Cell::new(1) };
}

fn parse_base_url(value: Option<String>) -> Result<Option<url::Url>, u32> {
    value
        .map(|v| {
            v.parse::<url::Url>()
                .map_err(|_| malformed("the strategy config's base_url is not a URL"))
        })
        .transpose()
}

pub fn validate_crn(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let text = std::str::from_utf8(bytes).map_err(|_| malformed("the CRN is not UTF-8"))?;
    let _: Crn = text.parse().map_err(|e| fail_auth(&AuthError::from(e)))?;
    Ok(Vec::new())
}

// A CRN or access key that does not parse is a configuration error, the
// class Rust's `AutoStrategy` reports (`INVALID_CRN`, `INVALID_ACCESS_KEY`)
// and the one `validate_crn` already uses. `STATUS_ENCODING` is kept for the
// JSON envelope itself.

pub fn create(config: &[u8]) -> Result<Vec<u8>, u32> {
    // Never serde_json's message: it can quote the config, which carries
    // the access key.
    let config: Config = serde_json::from_slice(config)
        .map_err(|_| malformed("the strategy config is not a JSON object of the expected shape"))?;
    let strategy = match config {
        Config::AccessKey {
            crn,
            access_key,
            base_url,
            refresh_ahead,
            refresh_floor_secs,
        } => {
            let access_key = Zeroizing::new(access_key);
            let crn: Crn = crn.parse().map_err(|e| fail_auth(&AuthError::from(e)))?;
            let key: AccessKey = access_key
                .parse()
                .map_err(|e| fail_auth(&AuthError::from(e)))?;
            let mut builder = AccessKeyStrategy::builder(crn, key).transport(WasiAuthTransport);
            if let Some(url) = parse_base_url(base_url)? {
                builder = builder.base_url(url);
            }
            if let Some(secs) = refresh_floor_secs {
                builder = builder.refresh_floor(std::time::Duration::from_secs(secs));
            }
            let strategy = builder.build().map_err(|e| fail_auth(&e))?;
            Strategy::AccessKey {
                _driver: refresh_ahead.then(|| strategy.drive_refresh()),
                strategy,
            }
        }
        Config::Oidc {
            crn,
            provider,
            base_url,
            cache_capacity,
        } => {
            let crn: Crn = crn.parse().map_err(|e| fail_auth(&AuthError::from(e)))?;
            let mut builder = OidcFederationStrategy::builder(crn, HostOidcProvider(provider))
                .transport(WasiAuthTransport);
            if let Some(url) = parse_base_url(base_url)? {
                builder = builder.base_url(url);
            }
            if let Some(capacity) = cache_capacity {
                builder = builder.cache_capacity(capacity);
            }
            Strategy::Oidc(builder.build().map_err(|e| fail_auth(&e))?)
        }
        Config::DeviceSession {
            workspace_dir,
            base_url,
            refresh_ahead,
            refresh_floor_secs,
        } => {
            if workspace_dir.is_empty() {
                return Err(malformed("the strategy config's workspace_dir is empty"));
            }
            Strategy::DeviceSession {
                workspace_dir,
                base_url: parse_base_url(base_url)?,
                plan: RefCell::new(DevicePlan {
                    driven: refresh_ahead,
                    floor: refresh_floor_secs.unwrap_or(REFRESH_FLOOR_SECS),
                    ..DevicePlan::default()
                }),
            }
        }
    };
    let id = NEXT.with(|next| {
        let id = next.get();
        next.set(id.wrapping_add(1).max(1));
        id
    });
    STRATEGIES.with(|items| {
        let _ = items.borrow_mut().insert(id, Rc::new(strategy));
    });
    Ok(id.to_string().into_bytes())
}

fn parse_handle(bytes: &[u8]) -> Result<u32, u32> {
    let refuse = || malformed("a strategy handle is not a decimal number");
    let text = std::str::from_utf8(bytes).map_err(|_| refuse())?;
    text.parse::<u32>().map_err(|_| refuse())
}

/// The strategy a handle names, shared with the operation about to run on it.
fn strategy(handle: &[u8]) -> Result<Rc<Strategy>, u32> {
    let id = parse_handle(handle)?;
    STRATEGIES.with(|items| items.borrow().get(&id).cloned().ok_or_else(no_strategy))
}

/// A token fetch, as a step operation: the strategy's current token, after
/// an exchange with CTS when it has none it can use. A device session's
/// token is read from the profile and never refreshed here; its output is
/// a frame that says whether the host should refresh it under its lock
/// ([`refresh`]), and once the token is no longer usable it is
/// `STATUS_AUTH_REFRESH_REQUIRED`.
pub fn token(handle: &[u8]) -> Result<Operation, u32> {
    let strategy = strategy(handle)?;
    Ok(Box::pin(async move {
        match &*strategy {
            Strategy::AccessKey { strategy, .. } => strategy
                .get_token()
                .await
                .map(|token| token.as_str().as_bytes().to_vec())
                .map_err(|e| fail_auth(&e)),
            Strategy::Oidc(strategy) => strategy
                .get_token()
                .await
                .map(|token| token.as_str().as_bytes().to_vec())
                .map_err(|e| fail_auth(&e)),
            Strategy::DeviceSession {
                workspace_dir,
                base_url,
                plan,
            } => cached_device_token(workspace_dir, base_url, plan),
        }
    }))
}

/// A fresh token needs only a profile read. The 90-second refresh window and
/// the backoff after a failed refresh are decided by stack-auth, so Go does
/// not duplicate those rules.
fn cached_device_token(
    workspace_dir: &str,
    base_url: &Option<url::Url>,
    plan: &RefCell<DevicePlan>,
) -> Result<Vec<u8>, u32> {
    let token = load_device_token(workspace_dir, base_url)?;
    let now = now_secs();
    let mut plan = plan.borrow_mut();
    plan.observe(&token, now);
    let _ = plan.schedule.used();
    // Past its expiry nothing can use the token. While a failed refresh
    // backs off, the caller gets that refresh's error at once rather than
    // refreshing again itself.
    if !token.is_usable() {
        if plan.schedule.backing_off(now) {
            if let Some(error) = &plan.last_error {
                return Err(fail_auth(error));
            }
        }
        return Err(STATUS_AUTH_REFRESH_REQUIRED);
    }
    // Inside the refresh window the token still works. With no host
    // refreshing ahead, it goes to the host with the flag set, so one
    // caller refreshes while the others keep using it. With a host
    // refreshing ahead, a token under the floor is refreshed before any
    // caller gets it, as an expired one is. The exception is a failed
    // refresh that is backing off.
    let left = token.expires_at().saturating_sub(now);
    if plan.driven && token.is_expired() && left < plan.floor && !plan.schedule.backing_off(now) {
        return Err(STATUS_AUTH_REFRESH_REQUIRED);
    }
    device_token_frame(&token, token.is_expired() && !plan.driven)
}

/// The device session's token in auth.json, checked as every read checks
/// it.
fn load_device_token(workspace_dir: &str, base_url: &Option<url::Url>) -> Result<Token, u32> {
    let token: Token = ProfileStore::new(workspace_dir)
        .load_profile()
        .map_err(|e| fail_profile(&e))?;
    if token.region().is_none() || token.client_id().is_none() {
        return Err(fail_auth(&stack_auth::NotAuthenticated.into()));
    }
    if base_url.is_none() {
        let _ = token.issuer().map_err(|e| fail_auth(&e))?;
    }
    Ok(token)
}

/// A device session's token read, as the frame `sa_auth_token` returns:
/// `{"access_token": text, "refresh_required": bool}`. The text is wiped
/// when the value drops, and the frame by the registry once the host has
/// taken it, as every token output is.
fn device_token_frame(token: &Token, refresh_required: bool) -> Result<Vec<u8>, u32> {
    HostValue::Map(vec![
        (
            "access_token".to_owned(),
            HostValue::text(token.access_token().as_str()),
        ),
        (
            "refresh_required".to_owned(),
            HostValue::Bool(refresh_required),
        ),
    ])
    .encode()
    .map_err(|_| internal("a device session's token could not be encoded"))
}

/// A device session's refresh, as a step operation. The host holds the
/// workspace's auth.json lock across every step of it. Building the
/// strategy from the store re-reads a token another process may have
/// rotated while the host waited for the lock, and the refreshed token is
/// saved before the operation finishes.
pub fn refresh(handle: &[u8]) -> Result<Operation, u32> {
    let strategy = strategy(handle)?;
    let session = device_session(&strategy)?;
    Ok(Box::pin(async move {
        let Strategy::DeviceSession {
            workspace_dir,
            plan,
            ..
        } = &*strategy
        else {
            unreachable!("device_session accepted it");
        };
        plan.borrow_mut().schedule.attempt_started();
        match session.get_token().await {
            Ok(token) => {
                device_refreshed(workspace_dir, plan);
                Ok(token.as_str().as_bytes().to_vec())
            }
            Err(error) => Err(device_refresh_failed(plan, error)),
        }
    }))
}

/// The device session in auth.json, rebuilt so it re-reads the token
/// another process may have rotated while the host waited for its lock.
fn device_session(strategy: &Strategy) -> Result<DeviceSessionStrategy, u32> {
    let Strategy::DeviceSession {
        workspace_dir,
        base_url,
        ..
    } = strategy
    else {
        return Err(out_of_order("only a device session strategy refreshes"));
    };
    let store = ProfileStore::new(workspace_dir);
    let mut builder =
        DeviceSessionStrategy::with_workspace_store(store).transport(WasiAuthTransport);
    if let Some(url) = base_url {
        builder = builder.base_url(url.clone());
    }
    builder.build().map_err(|e| fail_auth(&e))
}

/// Record a device session refresh that succeeded: plan for the token it
/// saved.
fn device_refreshed(workspace_dir: &str, plan: &RefCell<DevicePlan>) {
    let mut plan = plan.borrow_mut();
    plan.last_error = None;
    if let Ok(token) = ProfileStore::new(workspace_dir).load_profile::<Token>() {
        plan.observe(&token, now_secs());
    }
}

/// Record a device session refresh that failed: start or extend the
/// backoff, and keep the error to report again while it lasts. Returns
/// the error's status.
fn device_refresh_failed(plan: &RefCell<DevicePlan>, error: AuthError) -> u32 {
    let status = fail_auth(&error);
    let mut plan = plan.borrow_mut();
    plan.schedule.refresh_failed(&error, now_secs());
    plan.last_error = Some(error);
    status
}

/// When the strategy's next refresh ahead of expiry is due, as a step
/// operation: empty output while nothing is due until the token is used
/// again, else the time, in decimal seconds since the Unix epoch. The host
/// calls [`refresh_ahead`] when the time comes. An OIDC strategy is always
/// idle: its provider is asked for a JWT on each call, which a timer
/// cannot do.
pub fn next_refresh(handle: &[u8]) -> Result<Operation, u32> {
    let strategy = strategy(handle)?;
    Ok(Box::pin(async move {
        let next = match &*strategy {
            Strategy::AccessKey { strategy, .. } => strategy.next_refresh().await,
            Strategy::Oidc(_) => NextRefresh::Idle,
            Strategy::DeviceSession {
                workspace_dir,
                base_url,
                plan,
            } => {
                let mut plan = plan.borrow_mut();
                // No readable token is nothing to refresh ahead: the next
                // call reports why.
                match load_device_token(workspace_dir, base_url) {
                    Ok(token) => {
                        plan.observe(&token, now_secs());
                        plan.schedule.next()
                    }
                    Err(_) => {
                        stack_guest_abi::last_error::clear();
                        NextRefresh::Idle
                    }
                }
            }
        };
        Ok(match next {
            NextRefresh::Idle => Vec::new(),
            NextRefresh::At(at) => at.to_string().into_bytes(),
        })
    }))
}

/// Refresh ahead of expiry if a refresh is due, as a step operation, with
/// empty output. Nothing happens when the plan has moved on since the host
/// asked: a caller refreshed meanwhile, or another process rotated a device
/// session's token. For a device session the host holds the workspace's
/// auth.json lock across every step, as for [`refresh`].
pub fn refresh_ahead(handle: &[u8]) -> Result<Operation, u32> {
    let strategy = strategy(handle)?;
    let session = match &*strategy {
        Strategy::DeviceSession { .. } => Some(device_session(&strategy)?),
        _ => None,
    };
    Ok(Box::pin(async move {
        let due = |next: NextRefresh| matches!(next, NextRefresh::At(at) if at <= now_secs());
        match &*strategy {
            Strategy::AccessKey { strategy, .. } => {
                if due(strategy.next_refresh().await) {
                    strategy.refresh_now().await.map_err(|e| fail_auth(&e))?;
                }
            }
            Strategy::Oidc(_) => {}
            Strategy::DeviceSession {
                workspace_dir,
                base_url,
                plan,
            } => {
                let token = load_device_token(workspace_dir, base_url)?;
                let next = {
                    let mut plan = plan.borrow_mut();
                    plan.observe(&token, now_secs());
                    plan.schedule.next()
                };
                if due(next) {
                    let Some(session) = session else {
                        unreachable!("built for a device session");
                    };
                    plan.borrow_mut().schedule.attempt_started();
                    match session.refresh_now().await {
                        Ok(()) => device_refreshed(workspace_dir, plan),
                        Err(error) => return Err(device_refresh_failed(plan, error)),
                    }
                }
            }
        }
        Ok(Vec::new())
    }))
}

/// Remove a strategy. An operation paused on it goes on, and the strategy
/// is dropped when the last such operation finishes or is aborted.
pub fn free(handle: &[u8]) -> Result<Vec<u8>, u32> {
    let id = parse_handle(handle)?;
    STRATEGIES.with(|items| {
        let _removed = items.borrow_mut().remove(&id).ok_or_else(no_strategy)?;
        Ok(Vec::new())
    })
}

/// A handle that names no live strategy: never created, or already freed.
fn no_strategy() -> u32 {
    out_of_order("no strategy has this handle: it was never created, or was freed")
}

pub fn clear() {
    STRATEGIES.with(|items| items.borrow_mut().clear());
}
