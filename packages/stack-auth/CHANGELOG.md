
## [Unreleased]

### Features

- The HTTPS client offers the hybrid post-quantum key exchange `X25519MLKEM768`
  first. The workspace's rustls dependency now turns on `prefer-post-quantum`,
  which moves the group to the front of the aws-lc-rs default provider's order,
  so the ClientHello carries an `X25519MLKEM768` key share beside the X25519
  one. A server that chooses the hybrid group can agree on it in one round
  trip, and a server that prefers X25519 can still choose X25519.
  Before, the group was listed last with no key share, so a server that
  preferred it asked for a retry on the first connection, and other servers
  settled on X25519. It has no effect when the app installs ring or a provider
  with its own `kx_groups`. `stack-kms`, which has no changelog of its own, gets
  the same change through its `http` feature's rustls dependency.

## [0.44.0] - 2026-10-27

### ⚠ Breaking changes

- `OidcFederationStrategy` keeps one CTS token per provider JWT. It asks the
  `OidcProvider` for the caller's JWT on every `get_token` and keeps one
  refresh engine per distinct JWT in a bounded least-recently-used cache
  (1024 entries by default, `cache_capacity` on the builder). It used to
  serve one cached token to every caller until it expired, so on a server
  serving many users one user's requests could go out under another's token.
- Requires stack-profile 0.44.

### Features

- Every error carries a path-style miette code (`stack_auth::invalid_crn`)
  beside its unchanged frozen code, and implements stack-profile's
  `ErrorPayload`. `ERROR_CODES` lists every code. Re-exports `diagnostic` and
  `ErrorPayload`.
- `tls::client_config`, the rustls client configuration the crate's HTTP
  clients use.
- `OidcFederationStrategy::with_detected_workspace(provider)` builds the
  strategy without a CRN from the caller. The workspace is `CS_WORKSPACE_CRN`
  if that variable is set. Otherwise the workspace is the CLI's current
  workspace, read from its saved session. With neither, the result is
  `NotAuthenticated`. `OidcFederationStrategy::new(crn, provider)` is
  unchanged.
- `OidcFederationStrategy::builder_with_detected_workspace(provider)` returns
  a builder whose `build()` detects the workspace in the same way. Use it to
  set other options, such as a token store, without naming the workspace.
  `OidcFederationStrategy::builder(crn, provider)` is unchanged.
- `CredentialAuthStrategy::get_token_with_credential(credential)` issues the
  token for a credential handed in with the call. A strategy implements it
  or `AuthStrategy`, never both. So a call cannot forget its credential, and
  a credential is never ignored: either mistake does not compile.
- `StrategyKind` says which of the two kinds a strategy is, and is what
  stops a type from being both. Its `Kind` is `OwnIdentity` or
  `CredentialPerCall`. Every `AuthStrategy` has the kind `OwnIdentity`
  already, so an existing strategy needs no change. `CredentialAuthStrategy`
  requires the kind `CredentialPerCall`: a strategy that implements it also
  implements `StrategyKind`, with `type Kind = CredentialPerCall`. A type
  that implements both strategy traits does not compile.
- `OidcFederationStrategy::credential_per_call(crn)` builds a strategy that
  takes its JWT with each call and has no provider callback. It implements
  `CredentialAuthStrategy`, and has no `get_token`. `CredentialPerCall`
  stands where its provider would be: pass it to `with_detected_workspace`
  or to a builder for the other ways to build one. Both kinds of strategy
  use one cache and one exchange.
- An `OidcFederationStrategy` has one source for the JWT of a call. Built
  with an `OidcProvider`, it implements `AuthStrategy` and asks the
  provider: it has no `get_token_with_credential`, and no other method that
  takes a JWT from the caller. Built with `credential_per_call`, it takes
  the JWT with the call. Code built on these two traits, such as Stack KMS
  and Stack Encrypt, gets this rule from them.
- The constructors of `OidcFederationStrategy`, and
  `OidcFederationStrategyBuilder::build`, no longer require the provider
  type to be an `OidcProvider`, so that they also build a strategy with
  `CredentialPerCall`.

### Fixes

- Hashes with `sha2` 0.11, with its `zeroize` feature, in place of `sha2`
  0.10. The hasher now wipes its state when it drops. The JWT digest stamped
  on saved tokens and the digests of certificate keys are the same as before.
- TLS chains carrying the compromised eMudhra intermediate CA keys are
  refused as revoked, including their Sectigo cross-signs. The bundled client
  fails closed when that configuration cannot be built.
- A refused exchange's `ServerError` names the status and, for the auth
  server's JSON error, its `error_description`, never the response body.
- `AuthError::Store` keeps its cause as its `source()`, and a build without
  `http` whose strategy has no transport says so
  (`stack_auth::no_transport`).

## [0.43.0] - 2026-10-02


### ⚠ Breaking changes

- `RequestError`'s tuple payload is now `Box<dyn std::error::Error + Send + Sync + 'static>` instead of `reqwest::Error`. Construct it with `RequestError::from(reqwest_error)` (or box the error yourself) instead of `RequestError(reqwest_error)`, and recover the concrete error with `.0.downcast_ref::<reqwest::Error>()` instead of using `.0` as a `reqwest::Error` directly. `source()` is unchanged; the `Display` message is now "Request to the auth server failed" (it was "HTTP request failed").
- `DeviceClientError::Request` now carries a `RequestError` rather than a `reqwest::Error`; a match on that variant's payload changes type.
- `From<reqwest::Error> for AuthError` is removed. Every reqwest failure enters the crate through `ReqwestTransport` as a `RequestError`; a caller that lifted a `reqwest::Error` into `AuthError` directly should wrap it in `RequestError` (`AuthError::Request(RequestError(Box::new(e)))`) or, better, send through the transport.
- Depends on `cts-common` 0.43 (vitaminc 0.5) and `zerokms-protocol` 0.12.31, from crates.io. `Crn` (re-exported here), `Region`, `WorkspaceId` and the `cts-common` errors in this crate's API are `cts-common` 0.43 types, so a caller that passes them in needs `cts-common` 0.43 too.

### CI

- mutation-testing gate for stack-auth and stack-encrypt (cargo-mutants --in-diff)

### Documentation

- correct stale StaticTokenStrategy comments in Cargo manifests

### Features

- build stack-auth, stack-kms and stack-encrypt for WASI without reqwest
- classify credential rejections where the variants live
- a workspace CRN is reachable without reaching for cts-common
- an HTTP transport trait mirroring the guest's host import, reqwest behind `http`
- add Go credential strategies

### Fixes

- address review findings on the http feature split
- address Copilot review on error Display strings
- test modules keep a literal `cfg(test)` so the CRAP gate skips them; add the npm changeset
- the wire types print nothing secret, wipe their headers, and lend reqwest the body
- satisfy credential guest CI
- lock only device refresh
- never replay a spent refresh token after a failed save
- identify every auth request with a user-agent

### Miscellaneous

- per-crate rustdoc gates for the stack crates, fanned out by `doc`
- move to cipherstash/stack with its history: the first release from that repository's `release-plz.yml`, in a version group with stack-profile alone

### Refactoring

- replace crate-wide no-http allow(dead_code) with item-level http gates

### Testing

- pin mutation regression behavior
- cover remaining mutation paths
- address PR review findings
- keep browser launcher mutable
- address review notes on assertion messages

## [0.42.3] - 2026-08-26


### Features

- classify usage denials as typed, non-retryable errors

### Fixes

- address usage-denial-taxonomy code review findings
- close out remaining PR #2120 review items
- register Notified before dropping the state lock (PR #2120 review)
- decode client-side claims without requiring org_id

### Refactoring

- remove duplication flagged by PR #2120 review

### Testing

- include org_id in JWT fixtures
- include org_id in JWT fixtures

## [0.42.2] - 2026-08-17


### Documentation

- 🩹 correct the fixture comment for the hand-rolled decode

### Fixes

- upgrade jsonwebtoken 9→10 (CVE-2026-25537)

## [0.42.1] - 2026-08-12


### Miscellaneous

- update Cargo.toml dependencies

## [0.42.0] - 2026-07-19


### Miscellaneous

- update Cargo.toml dependencies

## [0.41.1] - 2026-07-17


### Miscellaneous

- update Cargo.toml dependencies

## [0.41.0] - 2026-07-17


### Miscellaneous

- update Cargo.toml dependencies

## [0.40.0] - 2026-07-09


### Miscellaneous

- update Cargo.toml dependencies


### Features

- add AuthError::Custom + from_error_code reconstruction

### Fixes

- export CustomError; reconstruct WORKSPACE_MISMATCH from payload

### Style

- rustfmt reflow in workspace_mismatch_from_payload


### Documentation

- document the typed-error / diagnostic-help contract
- recommend passing the strategy to an SDK, not getToken
- fix cookies.d.ts example for the Result API
- fix wasm-inline.mjs JSDoc for the Result API
- note the instanceof break in the changelog

### Features

- add actionable miette help to AuthError variants
- serialize AuthError across the FFI boundary
- return a Result instead of throwing

### Fixes

- resolve doc + CRAP CI gates on error.rs
- wrap napi static factories via facade classes
- update index.d.ts guard for the Result-typed surface
- mirror help/url onto failure.error on the wasm seam
- always brand the JS error with __authFailure
- guard wasm-inline getToken against a synchronous throw
- harden failure envelope against parse + key collision

### Miscellaneous

- bump vite in /packages/stack-auth/node
- make changesets adoption review-ready (CIP-3278)
- release as 0.41.0, not 1.0.0
- bundle the LICENSE in the published package
- drive the 0.41.0 release via changesets

### Refactoring

- hand-written index.d.ts re-exporter, drop apply-dts script
- derive .d.ts drift set from AuthError::ERROR_CODES
- decompose AuthError into per-error structs
- adopt AuthError::ERROR_CODES for the AuthFailure drift guards
- define AuthError codes as named constants
- route DeviceClientError through AuthError; tidy payload

### Testing

- port re-lock-window cancellation regression test (CIP-3159)
- derive drift-test expected set from error_code() source
- cover all #[diagnostic(help)] variants, not just one
- behavioural guards for the index.d.ts split, not source-text checks
- close coverage gaps in the index.d.ts split guards
- migrate tests, examples and docs to Result; v1.0.0
- close FFI-envelope coverage gaps from PR review
- guard the __CS_FAIL__ sentinel; clean up temp dir
- cover From<DeviceClientError> for the CRAP gate
- cover WORKSPACE_MISMATCH payload end-to-end



### CI

- make the CRAP workflow blocking

### Documentation

- note OidcFederationStrategy INVALID_CRN error-code change
- drop Rustdoc intra-link from binding doc comments

### Features

- add baseUrl override to OidcFederationStrategy (CIP-3246)
- expose base_url override on all auth strategies

### Fixes

- format baseUrl bindings + cover baseUrl override in tests

### Refactoring

- take a workspace CRN in OidcFederationStrategy
- address code-review findings on the CRN change
- durable index.d.ts additions + shared base_url helper

### Testing

- deterministic expiry-crossing refresh test; clear CRAP findings
- cover is_*_at boundaries and failed-refresh expiry path
- assert backwards wall-clock is handled gracefully
- scaffold cargo-fuzz pilot for public string parsers
- assert base_url override beats CS_CTS_HOST
- cover the napi baseUrl seam + the dts normaliser
- close the lopsided baseUrl/normaliser test asymmetries


### CI

- add cargo-crap (CRAP metric) coverage report
- reuse crap:stack-auth mise task in CRAP workflow


### Documentation

- point authorize_dto refresher links at structs

### Features

- OidcFederationStrategy — federate a third-party OIDC JWT into a CTS service token
- verify federated token's workspace in OidcFederationStrategy
- napi + wasm bindings for OidcFederationStrategy

### Miscellaneous

- adopt biome for JS/TS formatting + CI

### Refactoring

- drop audience from OidcFederationStrategy; clarify provider docs
- rename OAuthStrategy to DeviceSessionStrategy


### Documentation

- note InvalidToken alongside WorkspaceMismatch
- add 0.39.0 changelog entry
- refresh AutoStrategy detection-order comment
- note CS_CTS_HOST override on AccessKeyStrategy::new
- align AccessKeyStrategy.create JSDoc

### Features

- AccessKeyStrategy takes workspaceCrn, verifies token

### Fixes

- clippy unnecessary clones + cipherstash-client test prelude
- address PR review + CI failures

### Miscellaneous

- bump @cipherstash/auth to 0.38.0
- sync lockfile + README to 0.38.0

### Refactoring

- relocate bounds to stack-auth, drop legacy ServiceToken

### Testing

- cover WORKSPACE_MISMATCH at FFI boundary
- verify workspace check runs on every get_token call
- reject stored token bound to wrong workspace
- cover AutoStrategy happy path with explicit CRN
- cover AccessKeyStrategy.create happy path
- pin CRN-with-service_name behaviour on AccessKeyStrategy

### Style

- apply rustfmt




### Documentation

- annotate None literal in TokenStore doctest
- document slick API + cookieStore + /cookies entry

### Features

- add TokenStore trait for pluggable token caching
- wire TokenStore into AutoRefresh + AccessKeyStrategy
- AccessKeyStrategy.createWithStore JS-callback bindings
- slick options-object API + cookieStore helper
- add CallbackAuthStrategy for foreign-callback strategies

### Fixes

- zeroize JSON-serialised tokens; add assertion messages
- drop private intra-doc link to crate::refresher
- log JsTokenStore callback rejections (CIP-3114)
- scope `web-sys` to the wasm32 target
- Zeroize JsTokenStore JSON + default cookieStore to Secure
- drop redundant self:: link targets in module docs
- address PR #1959 review feedback

### Miscellaneous

- migrate napi platform sub-packages to peerDependencies optional
- regenerate index.d.ts; preserve manual AuthError block

### Refactoring

- release state mutex during TokenStore load; tighten comments
- extract save_refreshed_token + install_refreshed_token helpers
- rename callback helpers to *Fn, split into auth/store modules




### Documentation

- document why TokenResultPayload uses String

### Features

- wasm-bindgen sibling crate for Supabase Edge (Layer 3.5)
- make runtime work in Supabase Edge

### Fixes

- address Copilot review feedback + patch Dockerfiles

### Refactoring

- wasm32 support — cfg-gate filesystem and Send bounds
- 🚨 address review feedback on Layer 3 PR
- dedupe error code mapping + tighten bindings
- scope down to AccessKeyStrategy



### Miscellaneous

- release v0.34.1-alpha.2


### Miscellaneous

- release
- use explicit versions for cipherstash-client and stack-auth


### Miscellaneous

- updated the following local packages: cts-common, cts-common, stack-profile, zerokms-protocol


### Documentation

- 📝 add TypeScript example for AutoStrategy usage
- 📝 add CHANGELOG.md for @cipherstash/auth
- 📝 add INVALID_CRN to changelog error codes
- 📝 demonstrate whoami (subject/workspace) in examples
- 📝 update CHANGELOG with whoami fields and security notes

### Features

- ✨ expose auth strategies in @cipherstash/auth Node bindings
- ✨ add subject() and workspace_id() to ServiceToken
- add multi-workspace profile support (CIP-2942)
- require workspace to exist before switching

### Fixes

- 🩹 add INVALID_CRN error code and deduplicate zerokms_url
- 🔒️ derive OpaqueDebug on TokenResult to prevent token leaks
- 🔒️ derive OpaqueDebug on AutoStrategyOptions
- update integration tests for workspace-scoped profiles
- hard-error on token persistence failure, strengthen test assertions
- use npm install instead of npm ci in integration test tasks

### Miscellaneous

- 🔖 bump @cipherstash/auth to 0.35.0
- 🔧 regenerate index.d.ts from napi build
- release

### Refactoring

- ♻️ restructure stack-auth-node tests to follow conventions
- simplify workspace store usage

### Testing

- ✅ add unit tests for exposed auth strategies

### Style

- 💄 fix cargo fmt formatting
- 🎨 remove redundant comments from examples


### Documentation

- 📝 add TypeScript example for AutoStrategy usage
- 📝 add CHANGELOG.md for @cipherstash/auth
- 📝 add INVALID_CRN to changelog error codes
- 📝 demonstrate whoami (subject/workspace) in examples
- 📝 update CHANGELOG with whoami fields and security notes

### Features

- ✨ expose auth strategies in @cipherstash/auth Node bindings
- ✨ add subject() and workspace_id() to ServiceToken

### Fixes

- 🩹 add INVALID_CRN error code and deduplicate zerokms_url
- 🔒️ derive OpaqueDebug on TokenResult to prevent token leaks
- 🔒️ derive OpaqueDebug on AutoStrategyOptions

### Miscellaneous

- 🔖 bump @cipherstash/auth to 0.35.0
- 🔧 regenerate index.d.ts from napi build

### Refactoring

- ♻️ restructure stack-auth-node tests to follow conventions

### Testing

- ✅ add unit tests for exposed auth strategies

### Style

- 💄 fix cargo fmt formatting
- 🎨 remove redundant comments from examples
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

### Features

- add provisionDeviceClient Node.js binding and tests

### Fixes

- lock file
- add User-Agent header, rename to device_client, surface errors

### Miscellaneous

- clean up test imports and simplify mise task

### Refactoring

- extract device client provisioning from CLI into stack-auth
- rename provisionDeviceClient to bindClientDevice


### Documentation

- add README for stack-auth and include it as module docs
- add README for @cipherstash/auth npm package

### Fixes

- remove blank line to satisfy cargo fmt
- update vitaminc imports for 0.1.0-pre4.2 module restructure


### Documentation

- 📝 move token refresh docs and mermaid diagram to public AuthStrategy trait

### Fixes

- 🐛 fix race condition in get_token() when token expires during refresh

### Testing

- ✅ restructure auto_refresh tests into nested scenario modules


### Documentation

- 📝 fix AutoStrategy docs to reference CS_WORKSPACE_CRN not CS_REGION

### Features

- add AutoStrategyBuilder, Option<T> KeyProvider, and SecretKey::from_hex

### Fixes

- 🔥 remove unreleased AutoStrategy::new() deprecated method
- 🩹 remove unnecessary bytes.clone() and improve MissingWorkspaceCrn message
- 🩹 address PR review feedback

### Refactoring

- ♻️ replace with_region with with_workspace_crn and add
