---
"@cipherstash/auth": minor
---

**Breaking:** strategies now verify every CTS access token before handing it out. A token must be signed with RS256 by a key the CTS for the workspace's region publishes at `/.well-known/jwks.json`, name that CTS as its issuer, be within its expiry and not-before (with 60 seconds of clock skew allowed), name the access key as its subject for access-key strategies, and be for the expected workspace. A device session given no workspace CRN is held to the workspace of the session it starts from. A genuine token for another workspace is refused with `WORKSPACE_MISMATCH`, and any other that fails with `INVALID_TOKEN`. A token loaded from a `store` is verified too, and one that is refused is replaced by a fresh one in the same call.

The trusted CTS is pinned separately from `CS_CTS_HOST` and any `baseUrl` override, so a local mock's or self-hosted CTS's tokens are now refused. To use one, pass `skipTokenVerification: true`: as an option of `AutoStrategy.detect()`, the `wasm-inline` strategies, `csFederate`, `csFederationMiddleware`, `csFederateCurrent` and `csFederateRequest`, and in the new trailing `options` argument of `AccessKeyStrategy.create()`, `DeviceSessionStrategy.fromProfile()` and `OidcFederationStrategy.create()` / `createWithStore()` on the native entry. Never skip verification for a CTS you do not control. No environment variable turns it off.

A login is held to the same rule: `pollForToken()` does not save a session whose token fails, and `bindClientDevice()` does not use one. `beginDeviceCodeFlow()` and `bindClientDevice()` take the same `skipTokenVerification` option. `DeviceSessionStrategy.fromProfile()` and `AutoStrategy.detect()` now fail with `INVALID_TOKEN` when the saved session is from another region's CTS than the workspace CRN's, before anything is sent.

The signing keys are fetched on first use and shared by every strategy in the process for an hour, so building a strategy per request does not fetch them per request. The runtime must be able to reach the region's CTS.

The raw `./wasm` strategies throw a `TypeError` when `skipTokenVerification` is not a boolean, `null` or `undefined`.
