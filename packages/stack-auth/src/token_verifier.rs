//! Verification of the access tokens CTS issues, before a strategy hands one
//! out.
//!
//! Without it the client trusts whatever `authorize` returned: whoever
//! controls the auth URL (an injected `CS_CTS_HOST`, a compromised
//! dependency, a poisoned token store) can hand the client a token naming
//! any scopes, any issuer and any ZeroKMS endpoint, and the client sends key
//! requests where that token says.
//!
//! A [`TokenVerifier`] checks every token against a **trusted issuer that is
//! pinned separately from the auth URL**: the CTS host that service
//! discovery names for the workspace's region. The base URL override and
//! `CS_CTS_HOST` change where tokens are *requested*; they never change which
//! issuer is *trusted*. For each token it checks, in this order:
//!
//! 1. the header names `RS256` (what CTS signs with) — nothing else,
//!    `none` and the HMAC algorithms in particular, is accepted — and has no
//!    `crit` member: RFC 7515 §4.1.11 requires refusing a critical extension
//!    the verifier does not understand, and this one understands none;
//! 2. `iss` is the trusted issuer;
//! 3. `exp` has not passed and `nbf`, when present, has (with
//!    [`LEEWAY_SECS`] of clock skew allowed on each);
//! 4. `aud` contains the expected audience, when the strategy requested one,
//!    and `sub` is the expected principal, when the strategy knows it (an
//!    access key does: `CS|CSAK<key_id>`);
//! 5. the signature verifies under a key from the trusted issuer's JWKS
//!    (`<issuer>/.well-known/jwks.json`), never from a URL the token names.
//!
//! A token that fails any check is refused with one opaque
//! [`AuthError::InvalidToken`]; which check failed is logged at `warn`, and
//! nothing from the token itself is.
//!
//! A strategy hands out the same cached token on every call until it is
//! refreshed, so the last [`REMEMBERED_TOKENS`] tokens to verify are
//! remembered (as protected SHA-256 digests, compared in constant time) and
//! only their `exp` and `nbf` are checked again. More than one, because an
//! OIDC federation strategy shares one verifier across every user's cached
//! token. A new token is verified in full.
//!
//! The JWKS is cached for [`KEYS_TTL_SECS`]. A token signed by a key the
//! cache does not hold triggers an early refetch, so a rotated key works as
//! soon as one is allowed. Fetches, successful or failed, are at most one
//! every [`MIN_REFETCH_SECS`], so neither a run of forged `kid`s nor a CTS
//! outage turns every call into a request to CTS; a token signed by a key
//! published within that interval of the last fetch is refused. A fetch
//! abandoned part way (its caller timed out or was dropped) is not a failed
//! one: it is forgotten, and the next caller fetches again.
//!
//! Strategies on the bundled HTTP client start from the keys any of them last
//! fetched for the same issuer, and from when one last tried (see
//! [`SHARED_KEYS`]), so a process that builds a strategy per request does not
//! fetch the JWKS per request, nor wait on a failing one per request. While no
//! fetch has ever succeeded, a failure holds a new strategy off for only
//! [`SHARED_FAILURE_SECS`]: there is no key to fall back on, so one dropped
//! connection must not refuse every token for a minute.
//!
//! A token a [`TokenStore`] hands back is verified as it is loaded, and one
//! that is refused counts as a cache miss (see [`VerifiedStore`]).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use cts_common::claims::Audience;
use cts_common::{CtsServiceDiscovery, Region, ServiceDiscovery, WorkspaceId};
use url::Url;
use vitaminc_protected::{Equatable, Protected, ProtectedDigest};

use crate::auto_refresh::AutoRefresh;
use crate::clock::{system_clock, SharedClock};
use crate::error::{InvalidToken, ServerError};
use crate::token_store::TokenStore;
use crate::transport::{self, SharedTransport};
use crate::{AuthError, ServiceToken, Token};

/// Clock skew allowed on `exp` and `nbf`, matching what ZeroKMS allows.
pub(crate) const LEEWAY_SECS: u64 = 60;

/// How long a fetched JWKS is used before it is fetched again.
pub(crate) const KEYS_TTL_SECS: u64 = 60 * 60;

/// The shortest interval between two fetches of the JWKS. Also how often a
/// strategy replaces a token that keeps being refused (see
/// [`AutoRefresh::expire`]).
pub(crate) const MIN_REFETCH_SECS: u64 = 60;

/// How long after a failed fetch a new strategy waits before trying again
/// itself, when no strategy in the process has ever fetched the keys.
const SHARED_FAILURE_SECS: u64 = 5;

/// How many verified tokens are remembered.
pub(crate) const REMEMBERED_TOKENS: usize = 16;

/// The only signing algorithm accepted: CTS signs with RSASSA-PKCS1-v1_5 and
/// SHA-256.
const ALGORITHM: &str = "RS256";

/// The message every refused token gets. Which check failed is logged, not
/// returned (see the module docs).
const REFUSED: &str =
    "the access token could not be verified against the trusted CTS issuer's signing keys";

/// The verifier a strategy builder asks for at `build`: one trusting the
/// CTS that service discovery names for `region`, or `None` when the builder was
/// told to [skip it](crate::AccessKeyStrategyBuilder::skip_token_verification).
///
/// `region` is asked for only when verifying, so a strategy with
/// verification off fails in no new way.
///
/// Keys fetched over the bundled client are shared (see [`SHARED_KEYS`]).
pub(crate) fn resolve(
    verify_tokens: bool,
    region: impl FnOnce() -> Result<Region, AuthError>,
    audience: Option<String>,
    transport: &transport::Resolved,
) -> Result<Option<TokenVerifier>, AuthError> {
    if !verify_tokens {
        return Ok(None);
    }
    let issuer = CtsServiceDiscovery::endpoint(region()?)?;
    let verifier = TokenVerifier::new(
        issuer,
        audience,
        transport.transport.clone(),
        system_clock(),
    )?;
    Ok(Some(if transport.bundled {
        verifier.sharing_keys()
    } else {
        verifier
    }))
}

/// The signing keys last fetched over the bundled HTTP client, by JWKS URL.
///
/// Only the keys, when they were fetched and when a fetch last failed are
/// shared, as a copy each verifier takes when it is built. A fetch in progress
/// is not: a runtime such as Cloudflare Workers does not let one request wait
/// on another's I/O.
///
/// A caller's own transport neither reads nor writes these. It decides what
/// answers for the issuer's URL, so sharing would let one strategy's transport
/// choose the keys another trusts. The URLs come from service discovery, so
/// there is at most one entry per region.
static SHARED_KEYS: std::sync::Mutex<Option<HashMap<Url, KeyCache>>> = std::sync::Mutex::new(None);

fn shared_keys() -> std::sync::MutexGuard<'static, Option<HashMap<Url, KeyCache>>> {
    SHARED_KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `token`, which `engine` handed out, verified by `verifier` when there is
/// one.
///
/// A refused token is expired in `engine`'s cache, so a later call fetches
/// a new one rather than refusing the same token until it expires. A refusal
/// that keeps happening is retried at most once every [`MIN_REFETCH_SECS`]
/// (see [`AutoRefresh::expire`]).
pub(crate) async fn verify_cached<R, S>(
    verifier: Option<&TokenVerifier>,
    engine: &AutoRefresh<R, S>,
    token: ServiceToken,
) -> Result<ServiceToken, AuthError> {
    let Some(verifier) = verifier else {
        return Ok(token);
    };
    match verifier.verify(token.clone()).await {
        Err(err @ AuthError::InvalidToken(_)) => {
            engine.expire(&token).await;
            Err(err)
        }
        result => result,
    }
}

/// Verify `token`, which a login to the CTS for `region` returned or saved,
/// before it is saved or used outside a strategy.
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub(crate) async fn verify_login(token: &Token, region: Region) -> Result<(), AuthError> {
    let verifier = resolve(true, || Ok(region), None, &transport::resolve(None)?)?;
    if let Some(verifier) = verifier {
        let _ = verifier
            .verify(ServiceToken::new(token.access_token().clone()))
            .await?;
    }
    Ok(())
}

/// Trust `key` for `region` in every verifier on the bundled client, so a test
/// of one needs no network. Tests share a process under `cargo test`: use a
/// region no other test verifies for.
#[cfg(all(test, feature = "http", not(target_arch = "wasm32")))]
pub(crate) fn seed_shared_keys(region: Region, jwks: &str) {
    let issuer = CtsServiceDiscovery::endpoint(region).expect("a CTS for the region");
    let jwks_url = cts_common::oidc::jwks_url(issuer.as_str()).expect("a JWKS URL");
    let jwks: Jwks = serde_json::from_str(jwks).expect("a JWKS");
    let now = crate::token::now_unix_secs();
    let _ = shared_keys().get_or_insert_with(HashMap::new).insert(
        jwks_url,
        KeyCache {
            keys: jwks.keys.into_iter().filter_map(Jwk::into_key).collect(),
            fetched_at: Some(now),
            attempted_at: Some(now),
        },
    );
}

/// A [`TokenStore`] view that only hands back tokens `verifier` accepts, for
/// `workspace`.
///
/// A store outlives the strategy that wrote to it, and the settings that
/// strategy had. After an access key is rotated, or verification is turned
/// back on, it can hold a token this strategy refuses. A strategy built per
/// request would load and refuse that token on every request until it expired.
/// Here it is a miss, so the same call fetches a new one and saves it over
/// the refused one. So is a token for another workspace, which a store or
/// cookie name that two apps share can hold.
///
/// When the signing keys cannot be fetched the stored token is handed back:
/// it is verified again before any caller gets it, and that reports why.
pub(crate) struct VerifiedStore<S> {
    inner: S,
    verifier: Option<Arc<TokenVerifier>>,
    workspace: WorkspaceId,
}

impl<S> VerifiedStore<S> {
    pub(crate) fn new(
        inner: S,
        verifier: Option<Arc<TokenVerifier>>,
        workspace: WorkspaceId,
    ) -> Self {
        Self {
            inner,
            verifier,
            workspace,
        }
    }
}

impl<S: TokenStore> TokenStore for VerifiedStore<S> {
    async fn load(&self) -> Option<Token> {
        let token = self.inner.load().await?;
        let Some(verifier) = &self.verifier else {
            return Some(token);
        };
        let access_token = ServiceToken::new(token.access_token().clone());
        match verifier.examine(&access_token).await {
            Ok(()) => match access_token.verify_workspace(self.workspace) {
                Ok(_) => Some(token),
                Err(error) => {
                    tracing::debug!(%error, "ignoring a stored token for another workspace");
                    None
                }
            },
            Err(Failure::Keys(error)) => {
                tracing::warn!(
                    url = %verifier.jwks_url,
                    %error,
                    "could not fetch CTS's signing keys to verify a stored token"
                );
                Some(token)
            }
            Err(Failure::Rejected(rejection)) => {
                tracing::debug!(%rejection, "ignoring a stored token that does not verify");
                None
            }
        }
    }

    /// A token the verifier [disowns](TokenVerifier::disowns), such as one from
    /// another issuer, is not saved: a store shared with other processes would
    /// lose the token they can use.
    async fn save(&self, token: &Token) {
        if self
            .verifier
            .as_ref()
            .is_some_and(|verifier| verifier.disowns(token))
        {
            tracing::warn!("not storing a token the trusted CTS did not issue");
            return;
        }
        self.inner.save(token).await
    }
}

/// Verifies CTS access tokens against a pinned issuer's signing keys. See the
/// module docs.
pub(crate) struct TokenVerifier {
    issuer: Url,
    jwks_url: Url,
    audience: Option<String>,
    /// The principal every token must name in `sub`, when known.
    subject: Option<String>,
    transport: SharedTransport,
    clock: SharedClock,
    keys: std::sync::Mutex<KeyCache>,
    /// Whether fetched keys go into [`SHARED_KEYS`].
    shares_keys: bool,
    /// Held while the JWKS is fetched, so only one fetch runs at a time.
    fetching: tokio::sync::Mutex<()>,
    /// The last [`REMEMBERED_TOKENS`] tokens to verify, oldest first. The
    /// same bytes need only their times checked again.
    verified: std::sync::Mutex<VecDeque<Verified>>,
}

/// A token that verified: a SHA-256 digest of it, not the token itself, and
/// its times. The digest is wiped when it is evicted or dropped.
struct Verified {
    digest: TokenDigest,
    times: Times,
}

/// The SHA-256 of a bearer token, compared only in constant time.
type TokenDigest = Equatable<Protected<[u8; 32]>>;

fn digest(token: &ServiceToken) -> TokenDigest {
    let mut digest: ProtectedDigest<sha2_v011::Sha256> = ProtectedDigest::new();
    digest.update(&Protected::new(token.as_str().as_bytes().to_vec()));
    let mut out = Protected::new([0u8; 32]);
    digest.finalize_into(&mut out);
    out.into()
}

/// When a token is valid: until `exp`, and from `nbf` when it has one.
#[derive(Clone, Copy)]
struct Times {
    exp: u64,
    nbf: Option<u64>,
}

/// What [`TokenVerifier::cached_key`] found.
enum Lookup {
    /// The answer, with no fetch due.
    Done(Result<Option<SigningKey>, AuthError>),
    /// A fetch is due. Holds the cached key for the `kid`, which is stale,
    /// if there is one.
    Fetch(Option<SigningKey>),
}

#[derive(Clone, Default)]
struct KeyCache {
    keys: Vec<SigningKey>,
    /// When the keys were last fetched; `None` before the first fetch.
    fetched_at: Option<u64>,
    /// When a fetch was last attempted, successful or not. The attempt
    /// failed when this is not also when the keys were last fetched.
    attempted_at: Option<u64>,
}

/// One RSA public key from the JWKS, as big-endian modulus and exponent.
#[derive(Clone)]
struct SigningKey {
    kid: Option<String>,
    n: Vec<u8>,
    e: Vec<u8>,
}

impl TokenVerifier {
    pub(crate) fn new(
        issuer: Url,
        audience: Option<String>,
        transport: SharedTransport,
        clock: SharedClock,
    ) -> Result<Self, AuthError> {
        let issuer = crate::ensure_trailing_slash(issuer);
        let jwks_url = cts_common::oidc::jwks_url(issuer.as_str())?;
        Ok(Self {
            issuer,
            jwks_url,
            audience,
            subject: None,
            transport,
            clock,
            keys: std::sync::Mutex::new(KeyCache::default()),
            shares_keys: false,
            fetching: tokio::sync::Mutex::new(()),
            verified: std::sync::Mutex::new(VecDeque::with_capacity(REMEMBERED_TOKENS)),
        })
    }

    /// Start from the keys in [`SHARED_KEYS`], and add to them.
    fn sharing_keys(mut self) -> Self {
        self.shares_keys = true;
        let shared = shared_keys()
            .as_ref()
            .and_then(|shared| shared.get(&self.jwks_url).cloned());
        if let Some(mut cache) = shared {
            let now = self.clock.now_unix_secs();
            if cache.fetched_at.is_none() {
                // Back-dated, so that what is left of `MIN_REFETCH_SECS` runs
                // out `SHARED_FAILURE_SECS` after the failure.
                cache.attempted_at = cache
                    .attempted_at
                    .filter(|at| within(*at, now, SHARED_FAILURE_SECS))
                    .map(|at| at.saturating_sub(MIN_REFETCH_SECS - SHARED_FAILURE_SECS));
            }
            *self.cache() = cache;
        }
        self
    }

    #[cfg(all(test, feature = "http", not(target_arch = "wasm32")))]
    pub(crate) fn shares_keys(&self) -> bool {
        self.shares_keys
    }

    /// Apply `update` to this issuer's entry in [`SHARED_KEYS`], when this
    /// verifier shares.
    fn share(&self, update: impl FnOnce(&mut KeyCache)) {
        if self.shares_keys {
            update(
                shared_keys()
                    .get_or_insert_with(HashMap::new)
                    .entry(self.jwks_url.clone())
                    .or_default(),
            );
        }
    }

    /// Also require `sub` to be `subject`, when there is one.
    pub(crate) fn with_subject(mut self, subject: Option<String>) -> Self {
        self.subject = subject;
        self
    }

    /// Return `token` if it verifies, else [`AuthError::InvalidToken`].
    ///
    /// A failure to fetch the signing keys is the transport's or the
    /// server's error ([`AuthError::Request`] or [`AuthError::Server`]), not
    /// the token's: it says nothing about whether the token is genuine.
    pub(crate) async fn verify(&self, token: ServiceToken) -> Result<ServiceToken, AuthError> {
        match self.examine(&token).await {
            Ok(()) => Ok(token),
            Err(Failure::Keys(err)) => Err(err),
            Err(Failure::Rejected(rejection)) => {
                tracing::warn!(
                    issuer = %self.issuer,
                    %rejection,
                    "refused an access token that did not verify"
                );
                Err(AuthError::InvalidToken(InvalidToken(REFUSED.to_string())))
            }
        }
    }

    /// Every check on `token`, or only its times if it has passed before.
    async fn examine(&self, token: &ServiceToken) -> Result<(), Failure> {
        let digest = digest(token);
        match self.verified_times(&digest) {
            Some(times) => self.check_times(times),
            None => self.check(token.as_str()).await.map(|times| {
                self.remember(Verified { digest, times });
            }),
        }
    }

    /// Whether `token` names the trusted issuer as its own. This reads the
    /// claim without verifying the token.
    pub(crate) fn is_issuer_of(&self, token: &Token) -> Result<bool, AuthError> {
        Ok(crate::ensure_trailing_slash(token.issuer()?) == self.issuer)
    }

    /// Whether `token` is certainly not one the trusted issuer issued to this
    /// strategy, going by its claims and the keys already cached.
    ///
    /// It never fetches, so it can be asked while a lock is held. `false` is
    /// not a verdict: the token may be forged with a key this verifier has not
    /// looked up, or be genuine but refused for now because of its times.
    pub(crate) fn disowns(&self, token: &Token) -> bool {
        let Ok(parts) = Parts::split(token.access_token().as_str()) else {
            return true;
        };
        match self.check_claims(&parts) {
            Err(Failure::Rejected(Rejection::Expired | Rejection::NotYetValid)) => return false,
            Err(_) => return true,
            Ok(()) => {}
        }
        let key = self.cache().find(parts.header.kid.as_deref());
        key.is_some_and(|key| !rs256::verify(&key, parts.signed.as_bytes(), &parts.signature))
    }

    /// The times of a remembered token, if `digest` is one's.
    fn verified_times(&self, digest: &TokenDigest) -> Option<Times> {
        let remembered = self.verified.lock().unwrap_or_else(|e| e.into_inner());
        remembered
            .iter()
            .find(|verified| verified.digest.constant_time_eq(digest))
            .map(|verified| verified.times)
    }

    /// Remember `verified`, forgetting the oldest token when full.
    fn remember(&self, verified: Verified) {
        let mut remembered = self.verified.lock().unwrap_or_else(|e| e.into_inner());
        if remembered.len() >= REMEMBERED_TOKENS {
            drop(remembered.pop_front());
        }
        remembered.push_back(verified);
    }

    /// Every check, returning the token's times when they all pass.
    async fn check(&self, token: &str) -> Result<Times, Failure> {
        let parts = Parts::split(token)?;
        self.check_claims(&parts)?;
        let key = self
            .key_for(parts.header.kid.as_deref())
            .await?
            .ok_or(Rejection::UnknownKey)?;
        // Fetching the keys can take long enough for the token to expire.
        let times = parts.claims.times();
        self.check_times(times)?;
        if !rs256::verify(&key, parts.signed.as_bytes(), &parts.signature) {
            return Err(Rejection::Signature.into());
        }
        Ok(times)
    }

    fn check_times(&self, times: Times) -> Result<(), Failure> {
        let now = self.clock.now_unix_secs();
        if times.exp.saturating_add(LEEWAY_SECS) <= now {
            return Err(Rejection::Expired.into());
        }
        if times
            .nbf
            .is_some_and(|nbf| nbf > now.saturating_add(LEEWAY_SECS))
        {
            return Err(Rejection::NotYetValid.into());
        }
        Ok(())
    }

    fn check_claims(&self, parts: &Parts<'_>) -> Result<(), Failure> {
        if parts.header.alg != ALGORITHM {
            return Err(Rejection::Algorithm.into());
        }
        if parts.header.crit {
            return Err(Rejection::CriticalHeader.into());
        }
        let claims = &parts.claims;
        let issuer = Url::parse(&claims.iss)
            .map(crate::ensure_trailing_slash)
            .map_err(|_| Rejection::Issuer)?;
        if issuer != self.issuer {
            return Err(Rejection::Issuer.into());
        }
        self.check_times(claims.times())?;
        if let Some(expected) = &self.audience {
            if !claims
                .aud
                .as_ref()
                .is_some_and(|aud| aud.contains(expected))
            {
                return Err(Rejection::Audience.into());
            }
        }
        if let Some(expected) = &self.subject {
            if claims.sub.as_ref() != Some(expected) {
                return Err(Rejection::Subject.into());
            }
        }
        Ok(())
    }

    /// The key `kid` names, fetching the JWKS when the cache is empty or
    /// stale, or when it lacks that key.
    ///
    /// No more than one fetch is attempted every [`MIN_REFETCH_SECS`],
    /// whether the last one succeeded or failed, so neither a run of forged
    /// `kid`s nor a CTS outage turns every call into a request. While a fetch
    /// cannot be made or has failed, a key already in the cache is still
    /// used, even past [`KEYS_TTL_SECS`]: the keys are public, and a short
    /// outage of CTS's JWKS should not refuse tokens they verify.
    ///
    /// A fetch whose caller gives up part way (a timeout, a dropped request)
    /// is forgotten: the attempt it recorded is put back as it was, so the
    /// next caller fetches again rather than being told the keys are
    /// unavailable, and no caller is refused for a key the abandoned fetch
    /// never got to look for.
    ///
    /// One fetch runs at a time, and the cache is not locked while it runs.
    /// A caller that needs a key the cache does not hold waits for that
    /// fetch; a caller whose key is only stale uses it straight away, so a
    /// slow JWKS endpoint holds up at most the one caller fetching.
    async fn key_for(&self, kid: Option<&str>) -> Result<Option<SigningKey>, AuthError> {
        let stale = match self.cached_key(kid) {
            Lookup::Done(Ok(Some(key))) => return Ok(Some(key)),
            // No key, perhaps because a fetch is still running: wait for it
            // below, then look again.
            Lookup::Done(_) => None,
            Lookup::Fetch(stale) => stale,
        };
        let _fetching = match stale {
            Some(key) => match self.fetching.try_lock() {
                Ok(fetching) => fetching,
                Err(_) => return Ok(Some(key)),
            },
            None => self.fetching.lock().await,
        };
        // The fetch this caller waited for may already have answered.
        let stale = match self.cached_key(kid) {
            Lookup::Done(result) => return result,
            Lookup::Fetch(stale) => stale,
        };
        let now = self.clock.now_unix_secs();
        let previous = self.cache().attempted_at.replace(now);
        // Declared after `_fetching`, so it is dropped first: an abandoned
        // fetch is forgotten before the next one can start.
        let abandoned = ForgetAbandoned {
            verifier: self,
            previous: Some(previous),
        };
        let fetched = self.fetch_keys().await;
        abandoned.finished();
        let mut cache = self.cache();
        match fetched {
            Ok(keys) => {
                cache.keys = keys;
                cache.fetched_at = Some(now);
                self.share(|shared| *shared = cache.clone());
                Ok(cache.find(kid))
            }
            Err(err) => {
                // When it failed, not when it started: a fetch that timed out
                // started longer ago than others should be held off for.
                let failed_at = self.clock.now_unix_secs();
                self.share(|shared| shared.attempted_at = Some(failed_at));
                let Some(key) = stale else {
                    return Err(err);
                };
                tracing::warn!(
                    url = %self.jwks_url,
                    error = %err,
                    "could not refresh CTS's signing keys; using the cached ones"
                );
                Ok(Some(key))
            }
        }
    }

    /// What the cache can answer without a fetch.
    fn cached_key(&self, kid: Option<&str>) -> Lookup {
        let cache = self.cache();
        let now = self.clock.now_unix_secs();
        let fresh = cache
            .fetched_at
            .is_some_and(|at| within(at, now, KEYS_TTL_SECS));
        let cached = cache.find(kid);
        if fresh && cached.is_some() {
            return Lookup::Done(Ok(cached));
        }
        let tried_recently = cache
            .attempted_at
            .is_some_and(|at| within(at, now, MIN_REFETCH_SECS));
        if tried_recently {
            return Lookup::Done(match cached {
                Some(key) => Ok(Some(key)),
                None if cache.attempted_at != cache.fetched_at => Err(keys_unavailable()),
                None => Ok(None),
            });
        }
        Lookup::Fetch(cached)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, KeyCache> {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn fetch_keys(&self) -> Result<Vec<SigningKey>, AuthError> {
        tracing::debug!(url = %self.jwks_url, "fetching CTS signing keys");
        let response =
            transport::get(&self.transport, self.jwks_url.clone(), "application/json").await?;
        if !response.is_success() {
            return Err(AuthError::Server(ServerError::refused(
                response.status(),
                &response.text(),
            )));
        }
        // An unreadable JWKS is the server's fault, not the token's.
        let jwks: Jwks = response.json()?;
        Ok(jwks.keys.into_iter().filter_map(Jwk::into_key).collect())
    }
}

/// Whether `now` is less than `secs` after `at`. A clock that has stepped back
/// to before `at` says nothing about how long ago it was, so the answer is no:
/// one early fetch costs less than keys that stay frozen until it catches up.
fn within(at: u64, now: u64, secs: u64) -> bool {
    now >= at && now - at < secs
}

/// Puts back the attempt a fetch recorded if the fetch is dropped before it
/// finishes, so an abandoned fetch does not count as a failed one.
struct ForgetAbandoned<'a> {
    verifier: &'a TokenVerifier,
    /// `attempted_at` before the fetch; `None` once it has finished.
    previous: Option<Option<u64>>,
}

impl ForgetAbandoned<'_> {
    fn finished(mut self) {
        self.previous = None;
    }
}

impl Drop for ForgetAbandoned<'_> {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            self.verifier.cache().attempted_at = previous;
        }
    }
}

impl KeyCache {
    /// The key named `kid`. A token with no `kid` may only use a JWKS that
    /// holds exactly one key, so the choice is never a guess.
    fn find(&self, kid: Option<&str>) -> Option<SigningKey> {
        match kid {
            Some(kid) => self
                .keys
                .iter()
                .find(|key| key.kid.as_deref() == Some(kid))
                .cloned(),
            None => match self.keys.as_slice() {
                [only] => Some(only.clone()),
                _ => None,
            },
        }
    }
}

/// The last fetch of the signing keys failed, and it is too soon to try
/// again.
fn keys_unavailable() -> AuthError {
    AuthError::Request(crate::error::RequestError(Box::new(std::io::Error::other(
        "CTS's signing keys could not be fetched; retrying at most once a minute",
    ))))
}

/// Why [`TokenVerifier::check`] did not pass a token.
enum Failure {
    /// The signing keys could not be fetched. This says nothing about the
    /// token, and is returned as it is.
    Keys(AuthError),
    /// The token was refused.
    Rejected(Rejection),
}

impl From<AuthError> for Failure {
    fn from(err: AuthError) -> Self {
        Failure::Keys(err)
    }
}

impl From<Rejection> for Failure {
    fn from(rejection: Rejection) -> Self {
        Failure::Rejected(rejection)
    }
}

/// Why a token was refused. Logged, never returned.
#[derive(Debug)]
enum Rejection {
    Malformed,
    Algorithm,
    CriticalHeader,
    Issuer,
    Expired,
    NotYetValid,
    Audience,
    Subject,
    UnknownKey,
    Signature,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Malformed => f.write_str("the token is not a well-formed JWT"),
            Rejection::Algorithm => f.write_str("the token is not signed with RS256"),
            Rejection::CriticalHeader => {
                f.write_str("the token's header has a `crit` member, and no extension is supported")
            }
            Rejection::Issuer => f.write_str("the token's issuer is not the trusted issuer"),
            Rejection::Expired => f.write_str("the token has expired"),
            Rejection::NotYetValid => f.write_str("the token is not valid yet"),
            Rejection::Audience => f.write_str("the token is not for the expected audience"),
            Rejection::Subject => f.write_str("the token is not for the expected principal"),
            Rejection::UnknownKey => {
                f.write_str("the token's signing key is not one the trusted issuer publishes")
            }
            Rejection::Signature => f.write_str("the token's signature does not verify"),
        }
    }
}

/// A JWT split into what verification needs. Its header and claims are
/// read before the signature is checked, and are named for it.
struct Parts<'a> {
    header: UnverifiedHeader,
    claims: UnverifiedClaims,
    /// `header.claims`, the bytes the signature covers.
    signed: &'a str,
    signature: Vec<u8>,
}

#[derive(serde::Deserialize)]
struct UnverifiedHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    /// Whether the header has a `crit` member, whatever its value.
    #[serde(default, deserialize_with = "member_is_present")]
    crit: bool,
}

/// `true` for a member of any JSON type. Unlike `Option`, it counts a `null`
/// as present.
fn member_is_present<'de, D: serde::Deserializer<'de>>(member: D) -> Result<bool, D::Error> {
    <serde::de::IgnoredAny as serde::Deserialize>::deserialize(member).map(|_| true)
}

/// The claims verification checks, as the token states them. The rest are
/// read, unverified, by [`ServiceToken`]; once every check has passed they
/// are the issuer's.
#[derive(serde::Deserialize)]
struct UnverifiedClaims {
    iss: String,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    aud: Option<Audience>,
}

impl UnverifiedClaims {
    fn times(&self) -> Times {
        Times {
            exp: self.exp,
            nbf: self.nbf,
        }
    }
}

impl<'a> Parts<'a> {
    fn split(token: &'a str) -> Result<Self, Rejection> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let [header, claims, signature] = crate::jwt_segments(token).ok_or(Rejection::Malformed)?;
        let signed = &token[..header.len() + 1 + claims.len()];
        let decode = |segment: &str| {
            URL_SAFE_NO_PAD
                .decode(segment)
                .map_err(|_| Rejection::Malformed)
        };
        let header = serde_json::from_slice(&decode(header)?).map_err(|_| Rejection::Malformed)?;
        let claims = serde_json::from_slice(&decode(claims)?).map_err(|_| Rejection::Malformed)?;
        Ok(Self {
            header,
            claims,
            signed,
            signature: decode(signature)?,
        })
    }
}

#[derive(serde::Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

/// One entry of a JWKS. Only RSA signing keys are kept; anything else in the
/// set is ignored rather than failing the whole set.
#[derive(serde::Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

impl Jwk {
    fn into_key(self) -> Option<SigningKey> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        if self.kty != "RSA"
            || self.alg.as_deref().is_some_and(|alg| alg != ALGORITHM)
            || self
                .key_use
                .as_deref()
                .is_some_and(|key_use| key_use != "sig")
        {
            return None;
        }
        Some(SigningKey {
            kid: self.kid,
            n: URL_SAFE_NO_PAD.decode(self.n?).ok()?,
            e: URL_SAFE_NO_PAD.decode(self.e?).ok()?,
        })
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-256 over a key from the JWKS.
///
/// aws-lc-rs where it builds; RustCrypto's `rsa` on wasm32, where it does
/// not. Not vitaminc, the first choice for crypto here: it has no RSA
/// signature verification. Both refuse a modulus under 2048 bits. The RustCrypto backend is also
/// compiled into the host's tests, so both are run against the same vectors.
mod rs256 {
    use super::SigningKey;

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn verify(key: &SigningKey, message: &[u8], signature: &[u8]) -> bool {
        aws_lc::verify(key, message, signature)
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn verify(key: &SigningKey, message: &[u8], signature: &[u8]) -> bool {
        rust_crypto::verify(key, message, signature)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) mod aws_lc {
        use super::SigningKey;
        use aws_lc_rs::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};

        pub(in super::super) fn verify(key: &SigningKey, message: &[u8], signature: &[u8]) -> bool {
            RsaPublicKeyComponents {
                n: &key.n,
                e: &key.e,
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok()
        }
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(super) mod rust_crypto {
        use super::SigningKey;
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::sha2::Sha256;
        use rsa::signature::Verifier;
        use rsa::{BoxedUint, PublicKey};

        pub(in super::super) fn verify(key: &SigningKey, message: &[u8], signature: &[u8]) -> bool {
            // The sizes aws-lc's `RSA_PKCS1_2048_8192_SHA256` accepts.
            let Ok(public) = PublicKey::new_with_size_limits(
                BoxedUint::from_be_slice_vartime(&key.n),
                BoxedUint::from_be_slice_vartime(&key.e),
                2048..=8192,
            ) else {
                return false;
            };
            let Ok(signature) = Signature::try_from(signature) else {
                return false;
            };
            VerifyingKey::<Sha256>::new(public)
                .verify(message, &signature)
                .is_ok()
        }
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;
