#![doc(html_favicon_url = "https://cipherstash.com/favicon.ico")]
// The README is the crate's front page, but nearly all of it — the strategy
// table, the quick-start examples, the links — is about the bundled HTTP
// strategies, which only exist with `http`. Including it unconditionally would
// leave a no-http build documenting (and doctesting) an API it does not have.
#![cfg_attr(feature = "http", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "http"),
    doc = "Authentication strategies for [CipherStash](https://cipherstash.com) services."
)]
#![cfg_attr(
    not(feature = "http"),
    doc = "\nWithout the `http` feature this crate has no HTTP client of its own: the\
 strategies (`AutoStrategy`, `AccessKeyStrategy`, `DeviceSessionStrategy`,\
 `OidcFederationStrategy`) and the refresh engine are all here, and each\
 builder must be given an [`HttpTransport`] — how a host with its own\
 transport (a wasm module, say) runs them. [`AuthStrategyFn`] and\
 [`TokenStoreFn`] remain the escape hatches for acquisition and persistence\
 done entirely on the host's side. Enable the `http` feature for the bundled\
 `ReqwestTransport`, the native device-code flow, and the crate's full\
 documentation."
)]
// Security lints
#![deny(unsafe_code)]
#![warn(clippy::unwrap_used)]
#![warn(clippy::expect_used)]
#![warn(clippy::panic)]
// Prevent mem::forget from bypassing ZeroizeOnDrop
#![warn(clippy::mem_forget)]
// Prevent accidental data leaks via output
#![warn(clippy::print_stdout)]
#![warn(clippy::print_stderr)]
#![warn(clippy::dbg_macro)]
// Code quality
#![warn(unreachable_pub)]
#![warn(unused_results)]
#![warn(clippy::todo)]
#![warn(clippy::unimplemented)]
// Without `http` the crate has no HTTP client, not no strategies: `http` is
// the bundled `ReqwestTransport` and the two native flows that use it
// unconditionally (device binding, device code). Everything that needs
// reqwest by name carries its own `#[cfg(feature = "http")]` gate rather
// than a crate-wide `allow(dead_code)`, so the compiler verifies the
// partition in both directions.
// Relax in tests
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::expect_used))]
#![cfg_attr(test, allow(clippy::panic))]
#![cfg_attr(test, allow(unused_results))]

use std::future::Future;
use vitaminc::protected::OpaqueDebug;
use zeroize::ZeroizeOnDrop;

mod access_key;
mod auth_strategy_fn;
mod clock;
mod error;
mod service_token;
mod strategy_kind;
mod token;
mod token_store;
mod transport;

// The strategies that acquire and refresh tokens over HTTP, and the refresh
// engine they share. In every build: they send through whatever
// `HttpTransport` their builder was given, and only the bundled
// `ReqwestTransport` (their default) is behind the `http` feature.
mod access_key_refresher;
mod access_key_strategy;
mod authorize_dto;
mod auto_refresh;
mod auto_strategy;
mod device_session_refresher;
mod device_session_strategy;
mod oidc_federation_strategy;
mod oidc_refresher;
mod refresh_schedule;
mod refresher;

pub use error::StoreError;
pub use error::{
    AccessDenied, AlreadyConsumed, AuthError, AuthErrorKind, CustomError, InternalError,
    InvalidAccessKeyError, InvalidClient, InvalidCrn, InvalidGrant, InvalidToken, InvalidUrl,
    InvalidWorkspaceId, MissingWorkspaceCrn, NotAuthenticated, OrgNotProvisioned, RequestError,
    ServerError, TokenExpired, UnsupportedRegion, UsageLimitExceeded, WorkspaceMismatch,
};
/// [`ErrorPayload`]'s module: the payload and code-shape helpers the four
/// crates share.
pub use stack_profile::diagnostic;
/// The trait every error from this crate implements to hand over its
/// structured fields, and the rule for what an error may contain. Defined in
/// `stack-profile`, the crate all four of `stack-profile`, `stack-auth`,
/// `stack-kms` and `stack-encrypt` share.
pub use stack_profile::ErrorPayload;

// Filesystem-backed device identity and the interactive device-code flow are
// native-only — both pull `stack-profile` (which uses `dirs` + `gethostname`)
// and the device-code flow launches a browser via `open::that`. Wasm consumers
// use `DeviceSessionStrategy::with_token` or `AccessKeyStrategy`.
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod device_client;
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod device_code;
// The bundled reqwest clients' TLS configuration, this crate's and
// stack-kms's. Native only: on wasm32 the runtime's `fetch` owns TLS.
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub mod tls;

#[cfg(any(test, feature = "test-utils"))]
mod static_token_strategy;

#[cfg(test)]
mod test_support;

pub use access_key::{AccessKey, InvalidAccessKey};
pub use access_key_strategy::{AccessKeyStrategy, AccessKeyStrategyBuilder};
pub use auth_strategy_fn::AuthStrategyFn;
pub use auto_refresh::RefreshDriver;
pub use auto_strategy::{AutoStrategy, AutoStrategyBuilder};
pub use device_session_strategy::{DeviceSessionStrategy, DeviceSessionStrategyBuilder};
pub use oidc_federation_strategy::{
    profile_workspace_crn, OidcFederationStrategy, OidcFederationStrategyBuilder,
};
pub use oidc_refresher::{CredentialPerCall, OidcProvider, OidcProviderFn};
pub use refresh_schedule::{
    NextRefresh, RefreshSchedule, BACKOFF_CAP_SECS, REFRESH_AHEAD_SECS, REFRESH_FLOOR_SECS,
    REFRESH_JITTER_SECS,
};
pub use service_token::ServiceToken;
#[cfg(any(test, feature = "test-utils"))]
pub use static_token_strategy::StaticTokenStrategy;
pub use strategy_kind::{OwnIdentity, StrategyKind};
pub use token::Token;
pub use token_store::{InMemoryTokenStore, NoStore, TokenStore, TokenStoreFn};
#[cfg(feature = "http")]
pub use transport::ReqwestTransport;
pub use transport::{HttpRequest, HttpResponse, HttpTransport};

/// This crate's version: the product token in the `user-agent` every
/// request it builds carries (`stack-auth/<version> (<os> <arch>)`). A host
/// transport that replaces that value with one naming itself (the Go
/// binding's guest sends `stack-auth/<version> (Go)`) reads the version
/// here, so the product token means the same thing from every host.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Deprecated alias for [`DeviceSessionStrategy`].
///
/// Renamed to make the *renewal* (existing CTS session) vs *federation*
/// ([`OidcFederationStrategy`]) distinction explicit. The old name still
/// resolves so existing code keeps compiling; it will be removed in a future
/// major release.
#[deprecated(since = "0.36.0", note = "renamed to `DeviceSessionStrategy`")]
pub type OAuthStrategy = DeviceSessionStrategy;

/// Deprecated alias for [`DeviceSessionStrategyBuilder`].
#[deprecated(since = "0.36.0", note = "renamed to `DeviceSessionStrategyBuilder`")]
pub type OAuthStrategyBuilder = DeviceSessionStrategyBuilder;

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub use device_client::{bind_client_device, DeviceClientError};
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub use device_code::{DeviceCodeStrategy, DeviceCodeStrategyBuilder, PendingDeviceCode};

// Re-exports from stack-profile for backward compatibility.
#[cfg(not(target_arch = "wasm32"))]
pub use stack_profile::DeviceIdentity;

/// The workspace CRN every strategy is bound to, re-exported from
/// `cts-common`.
///
/// A strategy built by hand takes one — `AccessKeyStrategy::new(crn, key)`,
/// `OidcFederationStrategy::new(crn, provider)` — so a caller that names its
/// own strategy needs this type and nothing else from `cts-common`. Its
/// region drives service discovery and its workspace id verifies every
/// token issued.
pub use cts_common::Crn;

/// Token *acquisition* — strategies that produce a [`ServiceToken`].
///
/// Use [`AuthStrategy`] as the consumer-facing trait (e.g. when wiring
/// strategies into `cipherstash-client`). [`AuthStrategyFn`] is the
/// closure-shaped impl for callers that source tokens externally
/// (FFI, custom IPC).
///
/// For the *persistence layer* — pluggable storage that slots into an
/// existing strategy — see [`crate::store`].
///
/// All items in this module are also re-exported at the crate root.
pub mod auth {
    pub use crate::{
        AccessKey, AuthError, AuthStrategy, AuthStrategyBounds, AuthStrategyFn,
        CredentialAuthStrategy, HttpRequest, HttpResponse, HttpTransport, InvalidAccessKey,
        OwnIdentity, SecretToken, ServiceToken, StrategyKind,
    };

    #[cfg(feature = "http")]
    pub use crate::ReqwestTransport;

    pub use crate::{
        AccessKeyStrategy, AccessKeyStrategyBuilder, AutoStrategy, AutoStrategyBuilder,
        CredentialPerCall, DeviceSessionStrategy, DeviceSessionStrategyBuilder,
        OidcFederationStrategy, OidcFederationStrategyBuilder, OidcProvider, OidcProviderFn,
    };

    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::DeviceIdentity;

    #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
    pub use crate::{
        bind_client_device, DeviceClientError, DeviceCodeStrategy, DeviceCodeStrategyBuilder,
        PendingDeviceCode,
    };

    #[cfg(any(test, feature = "test-utils"))]
    pub use crate::StaticTokenStrategy;

    // Deprecated aliases, re-exported here too so `stack_auth::auth::OAuthStrategy`
    // consumers keep compiling alongside the crate-root aliases. See the
    // `OAuthStrategy` / `OAuthStrategyBuilder` definitions at the crate root.
    #[allow(deprecated)]
    pub use crate::{OAuthStrategy, OAuthStrategyBuilder};
}

/// Token *persistence* — pluggable backends for the service-token cache.
///
/// Use [`TokenStore`] as the trait, [`TokenStoreFn`] for closure-shaped
/// impls (cookies, KV blobs, Redis), and [`InMemoryTokenStore`] / [`NoStore`]
/// for ready-made implementations.
///
/// A `TokenStore` plugs into a concrete strategy via that strategy's
/// builder — it does *not* replace the strategy. For full token acquisition
/// (custom fetcher, FFI-hosted strategy), see [`crate::auth`].
///
/// For example, [`AccessKeyStrategyBuilder::with_token_store`](crate::AccessKeyStrategyBuilder::with_token_store).
///
/// All items in this module are also re-exported at the crate root.
pub mod store {
    pub use crate::{InMemoryTokenStore, NoStore, Token, TokenStore, TokenStoreFn};
}

/// A strategy for obtaining access tokens.
///
/// Implementations handle all details of authentication, token caching, and
/// refresh. Callers just call [`get_token`](AuthStrategy::get_token) whenever
/// they need a valid token.
///
/// The trait is designed to be implemented for `&T`, so that callers can use
/// shared references (e.g. `&DeviceSessionStrategy`) without consuming the strategy.
///
/// # Token refresh
///
/// All strategies that cache tokens ([`AccessKeyStrategy`], [`DeviceSessionStrategy`],
/// [`AutoStrategy`]) share the same internal refresh engine. Understanding the
/// refresh model helps predict how [`get_token`](AuthStrategy::get_token)
/// behaves under concurrent access.
///
/// ## Expiry vs usability
///
/// A token has two time thresholds:
///
/// - **Expired** — the token is within **90 seconds** of its `expires_at`
///   timestamp. This triggers a preemptive refresh attempt.
/// - **Usable** — the token has **not yet reached** its `expires_at` timestamp.
///   A token can be "expired" (in the preemptive sense) but still "usable"
///   (the server will still accept it).
///
/// ## Refreshing ahead of expiry
///
/// A token is refreshed before it expires, off the caller's path, by the
/// rule in [`RefreshSchedule`]: its refresh is due 90 to 120 seconds before
/// it expires (later for a token with little life left), and only while
/// the strategy is in use, so an idle process stops asking the auth server.
/// After a refresh fails, the next attempt waits about a second, doubling
/// up to [`BACKOFF_CAP_SECS`], and a minute after a refusal of the account.
///
/// On native targets an access-key or device-session strategy runs that
/// rule on a background task on the current Tokio runtime, started by the
/// first `get_token`. The task holds the strategy weakly and ends when it
/// is dropped. On wasm32 there is no task: a host can keep the timer itself
/// ([`AccessKeyStrategy::drive_refresh`]); without one, calls refresh as
/// described below.
///
/// An [`OidcFederationStrategy`] has no task on any target. Each user's
/// token is refreshed by that user's calls, as described below, so nothing
/// renews it once their requests stop, and nothing re-exchanges a JWT that
/// may have expired by then.
/// The refresh floor described below does not apply to it: a call inside
/// the 90 seconds before expiry refreshes, as with no task.
///
/// ## Short-lived tokens
///
/// A token that lasts less than 90 seconds is inside the refresh window
/// from the moment it arrives. Its background refresh is due half way
/// through its life, so a 60-second token is refreshed about every 30
/// seconds while it is in use. With the default floor, calls in the first
/// half of its life get it at once. Calls in the second half refresh it,
/// or wait for the background refresh. Keep the floor at or below half
/// the token's lifetime: with a larger floor, calls start waiting before
/// the background refresh is due.
///
/// ## What a call does
///
/// - **Its token still works**: it gets that token, at once. With a
///   background task or a host driving the refresh, it does not start or
///   wait for one. The exception is a token with less than the refresh
///   floor left: [`REFRESH_FLOOR_SECS`], 30 seconds unless set with
///   [`AccessKeyStrategyBuilder::refresh_floor`] or
///   [`DeviceSessionStrategyBuilder::refresh_floor`]. Under the floor, the
///   call refreshes the token itself, or waits for the refresh already
///   running. So it does not get back a token that may expire before it is
///   used. Without a task or a host, the first call within 90 seconds of
///   expiry refreshes and waits for its own refresh, while concurrent
///   callers get the current token.
/// - **The token has expired**: the first caller refreshes, and concurrent
///   callers wait for it, then all receive the new token. If a refresh has
///   failed and its backoff has not ended, the call fails at once with that
///   refresh's error instead.
/// - **There is no token yet**: the first caller authenticates, and
///   concurrent callers wait for it.
///
/// Only one refresh runs at a time, regardless of how many callers request a
/// token concurrently.
///
/// On native targets, refreshes run in an owned task on the current Tokio
/// runtime. Cancelling `get_token` cancels only that caller's wait: the exchange,
/// persistence and token installation continue, preserving rotating device
/// sessions. Keep the runtime alive until outstanding refreshes finish; runtime
/// shutdown can still interrupt them. On wasm32 the host drives refreshes inline
/// to completion (there is no Tokio task executor).
///
/// [`OidcFederationStrategy`] runs one such engine **per provider JWT**: its
/// provider is asked for the caller's JWT on every call, and the engine for
/// that JWT is the one that refreshes, so users sharing a client never share a
/// token. See its docs.
///
/// ## Flow diagram
///
/// ```mermaid
/// flowchart TD
///     Start["get_token()"] --> Lock["Acquire lock"]
///     Lock --> Cached{Token cached?}
///     Cached -- No --> InitAuth["Authenticate
///     (lock held)"]
///     InitAuth -- OK --> ReturnNew["Return new token"]
///     InitAuth -- NotFound --> ErrNotFound["NotAuthenticated"]
///     InitAuth -- Err --> ErrAuth["Return error"]
///     Cached -- Yes --> CheckRefresh{Expired?}
///
///     CheckRefresh -- "No (fresh)" --> ReturnOk["Return cached token"]
///
///     CheckRefresh -- "Yes (needs refresh)" --> InProgress{Refresh in progress?}
///     InProgress -- Yes --> WaitOrReturn["Return token if usable,
///     else wait for refresh"]
///     WaitOrReturn -- OK --> ReturnOk
///     WaitOrReturn -- "refresh failed" --> ErrExpired["TokenExpired"]
///
///     InProgress -- No --> HasCred{Refresh credential?}
///     HasCred -- None --> CheckUsable["Return token if usable,
///     else TokenExpired"]
///
///     HasCred -- Yes --> Usable{Still usable?}
///
///     Usable -- "Yes (preemptive)" --> NonBlocking["Refresh in background
///     (lock released)"]
///     NonBlocking --> ReturnOld["Return current token"]
///
///     Usable -- "No (fully expired)" --> Blocking["Refresh
///     (lock held)"]
///     Blocking -- OK --> ReturnNew2["Return new token"]
///     Blocking -- Err --> ErrExpired["TokenExpired"]
/// ```
#[cfg_attr(doc, aquamarine::aquamarine)]
#[cfg(not(target_arch = "wasm32"))]
pub trait AuthStrategy: Send {
    /// Retrieve a valid access token, refreshing or re-authenticating as needed.
    fn get_token(self) -> impl Future<Output = Result<ServiceToken, AuthError>> + Send;
}

/// Wasm32 variant of [`AuthStrategy`] — drops the `Send` bounds because
/// reqwest's fetch-backed futures aren't `Send` and edge runtimes are
/// single-threaded.
#[cfg(target_arch = "wasm32")]
pub trait AuthStrategy {
    /// Retrieve a valid access token, refreshing or re-authenticating as needed.
    fn get_token(self) -> impl Future<Output = Result<ServiceToken, AuthError>>;
}

/// A strategy that issues the token for a credential handed in with the
/// call.
///
/// [`AuthStrategy::get_token`] takes no argument. A strategy that issues a
/// different token for each caller therefore has to find the caller itself,
/// from a callback and whatever ambient state the callback reads. This trait
/// is the direct route: the caller hands the credential over with the
/// request, and the token it gets back is the one for that credential.
///
/// The credential is whatever the strategy exchanges for a token. For
/// [`OidcFederationStrategy`] it is a JWT from an identity provider, most
/// often that of the end user who signed in. It can also be the JWT of a
/// service or a job.
///
/// A strategy implements this trait or [`AuthStrategy`], never both.
/// [`StrategyKind`] holds that: this trait requires the kind
/// [`CredentialPerCall`], and every `AuthStrategy` has the kind
/// [`OwnIdentity`]. A type that implements both does not compile.
///
/// - A strategy that takes a credential with each call implements this
///   trait. It has no token for a call that brings no credential, so it has
///   no `get_token`. Code that forgets the credential does not compile.
///   [`OidcFederationStrategy::credential_per_call`] builds one.
/// - A strategy with an identity of its own implements [`AuthStrategy`]
///   ([`AccessKeyStrategy`], [`DeviceSessionStrategy`], [`AutoStrategy`], and
///   an [`OidcFederationStrategy`] built with an [`OidcProvider`]). It has
///   no `get_token_with_credential`, so code that passes a credential does
///   not compile against one. A credential is never ignored.
///
/// Like [`AuthStrategy`], it is implemented for `&T`.
///
// The example builds a strategy over the bundled HTTP transport, so it is
// in the docs only with `http`. Without it, a strategy is given a transport.
#[cfg_attr(
    feature = "http",
    doc = r#"# Example

```
use stack_auth::{CredentialAuthStrategy, OidcFederationStrategy, SecretToken};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse()?;
// Built once, at startup. No request is made.
let strategy = OidcFederationStrategy::credential_per_call(crn)?;

// A request handler passes the JWT of the user who signed in. Awaiting
// this future exchanges the JWT at the auth server for that user's token.
let jwt = SecretToken::new("header.payload.signature");
let token = (&strategy).get_token_with_credential(jwt);
# drop(token);
# Ok(())
# }
```"#
)]
#[cfg(not(target_arch = "wasm32"))]
pub trait CredentialAuthStrategy: StrategyKind<Kind = CredentialPerCall> + Send {
    /// Retrieve a valid access token for `credential`, refreshing or
    /// re-authenticating as needed.
    fn get_token_with_credential(
        self,
        credential: SecretToken,
    ) -> impl Future<Output = Result<ServiceToken, AuthError>> + Send;
}

/// Wasm32 variant of [`CredentialAuthStrategy`]: drops the `Send` bound, as
/// [`AuthStrategy`] does.
#[cfg(target_arch = "wasm32")]
pub trait CredentialAuthStrategy: StrategyKind<Kind = CredentialPerCall> {
    /// Retrieve a valid access token for `credential`, refreshing or
    /// re-authenticating as needed.
    fn get_token_with_credential(
        self,
        credential: SecretToken,
    ) -> impl Future<Output = Result<ServiceToken, AuthError>>;
}

/// Marker trait alias for the bounds an owned `AuthStrategy`-providing
/// credential type `C` must satisfy when held inside a long-lived client
/// (e.g. `cipherstash_client::ZeroKMS<C>` shared across requests).
///
/// - On native targets `C` must be `Send + Sync + 'static` so the client
///   can be carried across tokio task / `reqwest` worker boundaries.
/// - On `wasm32` the runtime is single-threaded and the typical credential
///   backing (a JS callable held by a `JsValue`) cannot cross threads
///   even in principle, so the `Send + Sync` requirement is dropped and
///   only `'static` remains.
///
/// Implemented via a blanket impl — any type satisfying the per-target
/// bounds automatically implements `AuthStrategyBounds`. Callers don't
/// implement it directly.
///
/// Mirrors the `cfg`-split already in place on [`AuthStrategy`] itself,
/// one layer up. Wasm consumers (e.g. `@cipherstash/protect-ffi` on
/// `wasm32-unknown-unknown`) can hold a `!Send + !Sync` credential type
/// without declaring `unsafe impl Send` / `Sync`.
#[cfg(not(target_arch = "wasm32"))]
pub trait AuthStrategyBounds: Send + Sync + 'static {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + 'static> AuthStrategyBounds for T {}

#[cfg(target_arch = "wasm32")]
pub trait AuthStrategyBounds: 'static {}
#[cfg(target_arch = "wasm32")]
impl<T: 'static> AuthStrategyBounds for T {}

/// A sensitive token string that is zeroized on drop and hidden from debug output.
///
/// `SecretToken` wraps a `String` and enforces two invariants:
///
/// - **Zeroized on drop**: the backing memory is overwritten with zeros when
///   the token goes out of scope, preventing it from lingering in memory.
/// - **Opaque debug**: the [`Debug`] implementation prints `"***"` instead of
///   the actual value, so tokens won't leak into logs or error messages.
///
/// Use [`SecretToken::new`] to wrap a string value (e.g. an access key
/// loaded from configuration or an environment variable).
#[derive(Clone, OpaqueDebug, ZeroizeOnDrop, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct SecretToken(String);

impl SecretToken {
    /// Create a new `SecretToken` from a string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the inner token string for FFI boundaries.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Read the `CS_CTS_HOST` environment variable and parse it as a URL.
///
/// Returns `Ok(None)` if the variable is not set or empty.
/// Returns `Ok(Some(url))` if the variable is set and valid.
/// Returns `Err(_)` if the variable is set but not a valid URL.
pub(crate) fn cts_base_url_from_env() -> Result<Option<url::Url>, AuthError> {
    match std::env::var("CS_CTS_HOST") {
        Ok(val) if !val.is_empty() => Ok(Some(val.parse()?)),
        _ => Ok(None),
    }
}

/// Ensure a URL has a trailing slash so that `Url::join` with relative paths
/// appends to the path rather than replacing the last segment.
pub(crate) fn ensure_trailing_slash(mut url: url::Url) -> url::Url {
    if !url.path().ends_with('/') {
        url.set_path(&format!("{}/", url.path()));
    }
    url
}

/// Decode a JWT payload by splitting on `.`, base64-decoding the middle
/// segment, and deserializing the JSON. Signatures are **not** verified — we
/// only ever read claims from a token we already hold.
///
/// This is the single decode path on every target. It deliberately avoids
/// `jsonwebtoken`: on wasm32 that crate pulls `ring` (which won't build), and on
/// native, `jsonwebtoken` 10 rejects any token whose header carries a non-string
/// field (e.g. Clerk's `srf: true`) before it even looks at the claims.
pub(crate) fn decode_jwt_payload<C>(token: &str) -> Result<C, AuthError>
where
    C: serde::de::DeserializeOwned,
{
    use base64::Engine;
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != 3 {
        return Err(AuthError::InvalidToken(error::InvalidToken(
            "JWT must have three segments".to_string(),
        )));
    }
    // Neither decoder's own message is passed on: base64's names a byte of
    // the token, and serde_json's can quote the claim it refused. A token is
    // a credential (see `ErrorPayload` for the rule).
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segments[1])
        .map_err(|_| {
            AuthError::InvalidToken(error::InvalidToken(
                "the JWT's claims segment is not base64url".to_string(),
            ))
        })?;
    serde_json::from_slice(&payload).map_err(|e| {
        AuthError::InvalidToken(error::InvalidToken(format!(
            "failed to decode JWT claims: {}",
            stack_profile::diagnostic::describe_json_error(&e)
        )))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A claims segment that does not decode is reported by kind and
    /// position, never by the decoder's text: base64's names a byte of the
    /// token, serde_json's quotes the claim it refused, and a token is a
    /// credential.
    #[test]
    fn a_jwt_whose_claims_do_not_decode_quotes_nothing_from_it() {
        use base64::Engine;
        let error = decode_jwt_payload::<serde_json::Value>("h.marker*claims.s").unwrap_err();
        assert!(matches!(error, AuthError::InvalidToken(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            "Invalid token: the JWT's claims segment is not base64url"
        );

        let claims =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"exp":"marker-claim"}"#);
        // serde_json's own text is `invalid type: string "marker-claim", ...`.
        let error =
            decode_jwt_payload::<std::collections::HashMap<String, u64>>(&format!("h.{claims}.s"))
                .unwrap_err();
        assert!(matches!(error, AuthError::InvalidToken(_)), "{error:?}");
        let shown = error.to_string();
        assert!(!shown.contains("marker"), "{shown}");
        assert!(shown.contains("line 1"), "{shown}");
    }

    /// The `error_code` strings are a stable contract surfaced across FFI
    /// (JS `Error.code`, Node-API codes), so pin every variant's code. If a
    /// new variant is added without a code, `error_code`'s exhaustive `kind()`
    /// dispatch fails to compile, so the contract can't silently drift.
    ///
    /// Also pins [`AuthError::ERROR_CODES`] against what `error_code` actually
    /// returns: every constructed variant's code must be declared there, and
    /// `ERROR_CODES` must hold exactly those codes. So the list can't grow
    /// stale entries or omit a real one — which is what the binding crates'
    /// union tests trust.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn auth_error_code_is_stable_for_every_variant() {
        use std::collections::BTreeSet;

        let workspace = "ZVATKW3VHMFG27DY"
            .parse::<cts_common::WorkspaceId>()
            .unwrap();

        let cases: Vec<(AuthError, &str)> = vec![
            (
                AuthError::AccessDenied(crate::error::AccessDenied),
                "ACCESS_DENIED",
            ),
            (
                AuthError::TokenExpired(crate::error::TokenExpired),
                "EXPIRED_TOKEN",
            ),
            (
                AuthError::InvalidGrant(crate::error::InvalidGrant),
                "INVALID_GRANT",
            ),
            (
                AuthError::InvalidClient(crate::error::InvalidClient),
                "INVALID_CLIENT",
            ),
            (
                AuthError::NotAuthenticated(crate::error::NotAuthenticated),
                "NOT_AUTHENTICATED",
            ),
            (
                AuthError::MissingWorkspaceCrn(crate::error::MissingWorkspaceCrn),
                "MISSING_WORKSPACE_CRN",
            ),
            (
                AuthError::AlreadyConsumed(crate::error::AlreadyConsumed),
                "ALREADY_CONSUMED",
            ),
            (
                AuthError::Server(crate::error::ServerError("boom".into())),
                "SERVER_ERROR",
            ),
            (
                AuthError::Internal(crate::error::InternalError("boom".into())),
                "INTERNAL_ERROR",
            ),
            (
                AuthError::InvalidToken(crate::error::InvalidToken("malformed".into())),
                "INVALID_TOKEN",
            ),
            (
                AuthError::OrgNotProvisioned(crate::error::OrgNotProvisioned(
                    "not provisioned".into(),
                )),
                "ORG_NOT_PROVISIONED",
            ),
            (
                AuthError::UsageLimitExceeded(crate::error::UsageLimitExceeded(
                    "over limit".into(),
                )),
                "USAGE_LIMIT_EXCEEDED",
            ),
            (
                AuthError::Custom(crate::error::CustomError("boom".into())),
                "CUSTOM",
            ),
            (
                AuthError::Request(crate::error::RequestError(Box::new(std::io::Error::other(
                    "connection refused",
                )))),
                "REQUEST_ERROR",
            ),
            (
                AuthError::from("not a url".parse::<url::Url>().unwrap_err()),
                "INVALID_URL",
            ),
            (
                AuthError::from("not-a-region".parse::<cts_common::Region>().unwrap_err()),
                "INVALID_REGION",
            ),
            (
                AuthError::from("not-a-crn".parse::<cts_common::Crn>().unwrap_err()),
                "INVALID_CRN",
            ),
            (
                AuthError::from("!".parse::<cts_common::WorkspaceId>().unwrap_err()),
                "INVALID_WORKSPACE_ID",
            ),
            (
                AuthError::from("".parse::<crate::access_key::AccessKey>().unwrap_err()),
                "INVALID_ACCESS_KEY",
            ),
            (
                AuthError::WorkspaceMismatch(crate::error::WorkspaceMismatch {
                    expected_workspace: workspace,
                    token_workspace: workspace,
                }),
                "WORKSPACE_MISMATCH",
            ),
            #[cfg(not(target_arch = "wasm32"))]
            (
                AuthError::from(stack_profile::ProfileError::HomeDirNotFound),
                "STORE_ERROR",
            ),
        ];

        let declared: BTreeSet<&str> = AuthError::ERROR_CODES.iter().copied().collect();

        let mut from_variants: BTreeSet<&str> = BTreeSet::new();
        for (err, expected) in cases {
            assert_eq!(err.error_code(), expected, "error_code for {err:?}");
            assert!(
                declared.contains(expected),
                "{expected} is returned by error_code() but missing from AuthError::ERROR_CODES",
            );
            from_variants.insert(expected);
        }

        assert_eq!(
            declared, from_variants,
            "AuthError::ERROR_CODES drifted from the codes error_code() returns",
        );
    }

    /// `from_error_code` reconstructs the fixed-message unit variants and
    /// `WORKSPACE_MISMATCH` (from its payload) to their own code, and everything
    /// else — message-carrying, foreign-wrapping, or unrecognised codes — to
    /// `Custom`, preserving the message verbatim.
    #[test]
    fn from_error_code_maps_known_codes_and_falls_back_to_custom() {
        use crate::AuthErrorKind;

        let empty = serde_json::Map::new();

        for code in [
            "NOT_AUTHENTICATED",
            "EXPIRED_TOKEN",
            "ACCESS_DENIED",
            "INVALID_GRANT",
            "INVALID_CLIENT",
            "MISSING_WORKSPACE_CRN",
            "ALREADY_CONSUMED",
        ] {
            let err = AuthError::from_error_code(code, "unused for unit variants", &empty);
            assert_eq!(err.error_code(), code, "unit code should round-trip");
            assert!(
                !matches!(err, AuthError::Custom(_)),
                "{code} should map to its typed variant, not Custom",
            );
        }

        // WORKSPACE_MISMATCH rebuilds from the exact `payload()` it serialized
        // with — round-tripping the code (message is re-derived from the fields).
        let workspace = "ZVATKW3VHMFG27DY"
            .parse::<cts_common::WorkspaceId>()
            .unwrap();
        let payload = crate::error::WorkspaceMismatch {
            expected_workspace: workspace,
            token_workspace: workspace,
        }
        .payload();
        let err = AuthError::from_error_code("WORKSPACE_MISMATCH", "unused", &payload);
        assert_eq!(err.error_code(), "WORKSPACE_MISMATCH");
        assert!(!matches!(err, AuthError::Custom(_)));

        // A message-carrying variant, a foreign-wrapping one, WORKSPACE_MISMATCH
        // with no usable payload, and an unrecognised code all collapse to Custom
        // with the message kept as-is (no double-applied `Display` prefix).
        for code in [
            "SERVER_ERROR",
            "REQUEST_ERROR",
            "WORKSPACE_MISMATCH",
            "SOME_UNRECOGNISED_CODE",
        ] {
            let err = AuthError::from_error_code(code, "Server error: boom", &empty);
            assert_eq!(err.error_code(), "CUSTOM", "{code} should map to Custom");
            assert_eq!(
                err.to_string(),
                "Server error: boom",
                "Custom preserves the wire message verbatim",
            );
        }
    }

    /// Every variant annotated with `#[diagnostic(help(..))]` must surface that
    /// help through `miette::Diagnostic` — it's what the CLI renders below the
    /// error message. Unlike `error_code`'s exhaustive match, `help` is optional
    /// and silently compiles if dropped, so pin all six (and a couple of
    /// un-annotated variants that must stay `None`) explicitly.
    #[test]
    fn annotated_variants_expose_diagnostic_help() {
        use miette::Diagnostic;

        let workspace = "ZVATKW3VHMFG27DY"
            .parse::<cts_common::WorkspaceId>()
            .unwrap();

        // (variant, substring its help must contain) — one row per annotation.
        let with_help: Vec<(AuthError, &str)> = vec![
            (
                AuthError::from("not-a-region".parse::<cts_common::Region>().unwrap_err()),
                "supported region",
            ),
            (
                AuthError::from("not-a-crn".parse::<cts_common::Crn>().unwrap_err()),
                "crn:<region>:<workspace-id>",
            ),
            (
                AuthError::WorkspaceMismatch(crate::error::WorkspaceMismatch {
                    expected_workspace: workspace,
                    token_workspace: workspace,
                }),
                "different workspace",
            ),
            (
                AuthError::MissingWorkspaceCrn(crate::error::MissingWorkspaceCrn),
                "CS_WORKSPACE_CRN",
            ),
            (
                AuthError::NotAuthenticated(crate::error::NotAuthenticated),
                "stash auth login",
            ),
            (
                AuthError::from("".parse::<crate::access_key::AccessKey>().unwrap_err()),
                "CSAK<key-id>.<secret>",
            ),
            (
                AuthError::Request(crate::error::RequestError(Box::new(std::io::Error::other(
                    "refused",
                )))),
                "network path",
            ),
            (
                AuthError::InvalidGrant(crate::error::InvalidGrant),
                "stash auth login",
            ),
            (
                AuthError::from("short".parse::<cts_common::WorkspaceId>().unwrap_err()),
                "16 base32 characters",
            ),
            (
                AuthError::AlreadyConsumed(crate::error::AlreadyConsumed),
                "new device-code flow",
            ),
            (
                AuthError::from(stack_profile::ProfileError::NotFound {
                    path: "auth.json".into(),
                }),
                "stash auth login",
            ),
        ];

        for (err, substring) in with_help {
            let help = err.help().map(|h| h.to_string());
            assert!(
                help.as_deref().is_some_and(|h| h.contains(substring)),
                "{err:?} should carry help containing {substring:?}, got: {help:?}",
            );
        }

        // Un-annotated variants must report no help — keeps the contract
        // symmetric so a stray annotation doesn't slip in unnoticed.
        for err in [
            AuthError::TokenExpired(crate::error::TokenExpired),
            AuthError::InvalidToken(crate::error::InvalidToken("malformed".to_string())),
        ] {
            assert!(
                err.help().is_none(),
                "{err:?} has no #[diagnostic(help)] and should report None",
            );
        }
    }

    /// `CS_CTS_HOST` overrides CTS discovery only when it holds something:
    /// set-but-empty reads as unset (a shell that exports the variable blank
    /// must not become a URL parse error), and a value that is there is
    /// parsed, not ignored.
    #[test]
    fn cts_base_url_from_env_treats_empty_as_unset() {
        let read =
            |value: Option<&str>| temp_env::with_var("CS_CTS_HOST", value, cts_base_url_from_env);

        assert!(matches!(read(None), Ok(None)), "unset → no override");
        assert!(matches!(read(Some("")), Ok(None)), "empty → no override");
        assert_eq!(
            read(Some("https://cts.example.com/"))
                .expect("a valid URL parses")
                .map(String::from),
            Some("https://cts.example.com/".to_string()),
        );
        assert!(
            matches!(read(Some("not a url")), Err(AuthError::InvalidUrl(_))),
            "a malformed override is an error, not ignored",
        );
    }
}
