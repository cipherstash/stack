# stack-auth

[![Crates.io Version](https://img.shields.io/crates/v/stack-auth?style=for-the-badge)](https://crates.io/crates/stack-auth)
[![docs.rs](https://img.shields.io/docsrs/stack-auth?style=for-the-badge)](https://docs.rs/stack-auth/)
[![Built by CipherStash](https://raw.githubusercontent.com/cipherstash/meta/refs/heads/main/csbadge.svg)](https://cipherstash.com)

 [Website](https://cipherstash.com) | [Docs](https://cipherstash.com/docs) | [Discord](https://discord.com/invite/5qwXUFb6PB)

Authentication strategies for [CipherStash](https://cipherstash.com) services.

All strategies implement the [`AuthStrategy`] trait, which provides a single
[`get_token`](AuthStrategy::get_token) method that returns a valid
[`ServiceToken`]. Token caching and refresh are handled automatically.

## Strategies

| Strategy | Use case | Credentials |
|---|---|---|
| [`AutoStrategy`] | Recommended default — detects credentials automatically | `CS_CLIENT_ACCESS_KEY` + `CS_WORKSPACE_CRN`, or `~/.cipherstash/auth.json` |
| [`AccessKeyStrategy`] | Service-to-service / CI | Static access key + workspace CRN |
| [`DeviceSessionStrategy`] | Long-lived sessions with refresh | OAuth token (from device code flow or disk) |
| [`DeviceCodeStrategy`] | CLI login ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)) | User authorizes in browser |
| `StaticTokenStrategy` | Tests only (`test-utils` feature) | Pre-obtained token used as-is |

## Quick start

For most applications, [`AutoStrategy`] is the simplest way to get started:

```no_run
use stack_auth::AutoStrategy;

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let strategy = AutoStrategy::detect()?;
// That's it — get_token() handles the rest.
# Ok(())
# }
```

For service-to-service authentication with an access key:

```no_run
use stack_auth::AccessKeyStrategy;
use cts_common::Crn;

# fn run() -> Result<(), Box<dyn std::error::Error>> {
let crn: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse()?;
let key = "CSAKkeyId.keySecret".parse()?;
let strategy = AccessKeyStrategy::new(crn, key)?;
# Ok(())
# }
```

## Error handling

Every fallible operation returns [`AuthError`], a structured enum in which
each variant wraps a dedicated error struct. Errors are designed to tell the
developer exactly what to do next:

- **Stable machine-readable codes** — [`AuthError::error_code`] returns a
  `SCREAMING_CASE` identifier (e.g. `NOT_AUTHENTICATED`,
  `WORKSPACE_MISMATCH`) suitable for logs, metrics, and programmatic
  handling. The same taxonomy crosses the FFI boundary: the
  [`@cipherstash/auth`](https://www.npmjs.com/package/@cipherstash/auth) npm
  package surfaces these codes as the `type` discriminant of its typed
  `AuthFailure` union.
- **Actionable help** — every variant implements
  [`miette::Diagnostic`](https://docs.rs/miette), so `help()` (and `url()`
  when present) carry remediation guidance, e.g. `NOT_AUTHENTICATED` says
  ``Log in with `stash login`, or set `CS_CLIENT_ACCESS_KEY` for
  service-to-service auth.`` Applications that render errors through miette
  (like the Stash CLI) show this automatically.
- **Structured payload** — variants carry typed fields rather than
  pre-formatted strings; e.g. [`WorkspaceMismatch`] exposes
  `expected_workspace` and `token_workspace` so callers can act on the
  values, not parse a message.

```no_run
use miette::Diagnostic;
use stack_auth::{AuthError, AutoStrategy};

fn report(err: &AuthError) {
    eprintln!("[{}] {err}", err.error_code());
    if let Some(help) = err.help() {
        eprintln!("  help: {help}");
    }
    if let Some(url) = err.url() {
        eprintln!("  more: {url}");
    }
    if let AuthError::WorkspaceMismatch(m) = err {
        eprintln!(
            "  token belongs to {}, strategy expects {}",
            m.token_workspace, m.expected_workspace
        );
    }
}

match AutoStrategy::detect() {
    Ok(_strategy) => { /* authenticated */ }
    Err(err) => report(&err),
}
```

## Extensibility

`stack-auth` exposes two layers that can be plugged independently:

```text
            ┌──────────────────────────────────────────────────┐
            │  AuthStrategy ─ acquisition layer                │
            │  get_token() -> ServiceToken                     │
            │  AccessKeyStrategy / DeviceSessionStrategy / AutoStrategy│
            │  ── or ──                                        │
            │  AuthStrategyFn (closure → AuthStrategy)         │
            └────────────────────────┬─────────────────────────┘
                                     │ uses
            ┌────────────────────────▼─────────────────────────┐
            │  TokenStore ─ persistence layer                  │
            │  load() / save() of Token                        │
            │  InMemoryTokenStore / NoStore                    │
            │  ── or ──                                        │
            │  TokenStoreFn (closures → TokenStore)            │
            └──────────────────────────────────────────────────┘
```

Use [`TokenStoreFn`] when you want stack-auth's own strategies to handle
HTTP/refresh, but you need to plug in custom **persistence** (a cookie,
a KV blob, Redis). Wire it via the strategy's builder.

Use [`AuthStrategyFn`] when you want to bring your own **token acquisition**
end-to-end — typically because the strategy lives across an FFI boundary
(e.g. a JS `getToken()` reached via `protect-ffi`). The closure runs every
time a token is needed.

Beneath both sits the **transport**: every strategy sends its requests
through an [`HttpTransport`], and the bundled [`ReqwestTransport`] is only
the default. Implement the trait to run the real strategies over an HTTP
client that is not reqwest — a host runtime's, or a stub in a test — and hand
it to the strategy's builder. The trait is one method, in the shape of a
plain request and response:

```rust,no_run
use stack_auth::{AccessKey, AccessKeyStrategy, HttpRequest, HttpResponse, HttpTransport, RequestError};
use cts_common::Crn;

struct MyTransport;

impl HttpTransport for MyTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, RequestError> {
        // `request.method()`, `request.url()`, `request.headers()`, `request.body()`
        let (status, headers, body) = my_http_client(request).await?;
        Ok(HttpResponse::new(status, headers, body))
    }
}
# async fn my_http_client(_: HttpRequest) -> Result<(u16, Vec<(String, String)>, Vec<u8>), RequestError> { unimplemented!() }

# fn run() -> Result<(), Box<dyn std::error::Error>> {
let crn: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse()?;
let key: AccessKey = "CSAKmyKeyId.myKeySecret".parse()?;
let strategy = AccessKeyStrategy::builder(crn, key)
    .transport(MyTransport)
    .build()?;
# Ok(())
# }
```

One transport can serve several strategies: `Arc<T>` implements the trait
whenever `T` does, so hand each builder a clone of the `Arc`. Without the
`http` feature there is no bundled transport, so `.transport(..)` is required
rather than optional; nothing else about the strategies changes.

Module paths mirror this split: [`stack_auth::auth`](crate::auth) groups the
acquisition layer, [`stack_auth::store`](crate::store) groups the persistence
layer. All items are also re-exported at the crate root.

## Security

Sensitive values ([`SecretToken`]) are automatically zeroized when dropped
and are masked in [`Debug`](std::fmt::Debug) output to prevent accidental
leaks in logs.

### Verifying tokens

A strategy verifies every token before handing it out. The token must be
signed with RS256 by a key that the trusted issuer publishes at
`<issuer>/.well-known/jwks.json`, name that issuer as `iss`, and be within
its `exp` and `nbf`. A token whose header has a `crit` member is refused, since
no critical extension is supported. An access key strategy also requires `sub`
to name its key (`CS|CSAK<key_id>`), so a real token issued to another key
cannot stand in for this one, and with an `audience` the token must be for that
audience. A token that fails is refused with [`AuthError::InvalidToken`], and a
token for another workspace with [`AuthError::WorkspaceMismatch`]. A device
session given no workspace CRN is held to the workspace of the session it
starts from, so a refresh cannot move it to another workspace.

A token loaded from a [`TokenStore`] is verified as well. One that is refused,
such as a token issued to an access key since rotated, is replaced by a fresh one
in the same call. A new token is not saved when its claims or signature show that
the trusted CTS did not issue it, so a wrong auth URL does not overwrite a shared
store or a saved device session. A token signed with a key the strategy has not
fetched is saved, since the CTS may just have rotated its keys. It is still
refused if it does not verify.

A device-code login verifies the token before saving the session, and
`bind_client_device` verifies the saved token before asking for a client key. For
a mock, use `DeviceCodeStrategyBuilder::skip_token_verification()` and
`bind_client_device_unverified`.

The trusted issuer is the CTS that serves the workspace's region: the CRN's
region when the strategy has one, and for a saved device session with no CRN,
the region saved with the session. A saved session from another region's CTS is
refused when the strategy is built, before anything is sent. The issuer is
pinned separately from the auth URL: `base_url()` and `CS_CTS_HOST` change
where tokens are requested, never which issuer is trusted, so a redirected
auth URL cannot hand the client a token naming its own ZeroKMS endpoint.

The signing keys are fetched the first time a strategy verifies a token, then
cached for an hour and shared by the process's strategies (those given their own
`transport` each fetch their own), so a process needs to reach the region's CTS as well as any
`base_url()`.

A CTS that is not the region's own, such as a local mock, issues tokens that
name another issuer, and they are refused. To use one, call
`skip_token_verification()` on the strategy's builder. The strategy then trusts
whatever the auth URL returns, so never do this for a CTS you do not control.
No environment variable turns verification off.

```rust,no_run
use stack_auth::{AccessKey, AccessKeyStrategy};
use cts_common::Crn;

# fn run() -> Result<(), Box<dyn std::error::Error>> {
let crn: Crn = "crn:ap-southeast-2.aws:ZVATKW3VHMFG27DY".parse()?;
let key: AccessKey = "CSAKmyKeyId.myKeySecret".parse()?;
let strategy = AccessKeyStrategy::builder(crn, key)
    .base_url("http://localhost:3001".parse()?)
    .skip_token_verification()
    .build()?;
# Ok(())
# }
```

## Token refresh

All strategies that cache tokens ([`AccessKeyStrategy`], [`DeviceSessionStrategy`],
[`AutoStrategy`]) share the same internal refresh engine. See the
[`AuthStrategy`] trait docs for a full description of the concurrency model
and flow diagram.
