# Security Policy

CipherStash takes the security of our software, infrastructure, and customers extremely seriously.
This document describes the security posture, reporting process, and guidelines for this repository and associated packages.

## Supported Packages

This repository is the CipherStash Stack monorepo for JavaScript/TypeScript. It publishes the following packages to npm:

| Package | Description |
| ------- | ----------- |
| `@cipherstash/stack` | Main package: encryption client, schema, EQL v3 typed client |
| `stash` | CipherStash CLI |
| `@cipherstash/nextjs` | Next.js helpers |
| `@cipherstash/migrate` | Plaintext-to-encrypted column migration tooling |
| `@cipherstash/manage` | Management SDK for CTS and ZeroKMS: access keys, members, OIDC providers, workspaces, keysets and clients |
| `@cipherstash/stack-prisma` | Prisma Next integration (searchable field-level encryption for Postgres) |
| `@cipherstash/stack-drizzle` | Drizzle ORM integration for `@cipherstash/stack` (EQL v3) |
| `@cipherstash/stack-supabase` | Supabase integration for `@cipherstash/stack` (EQL v3) |
| `@cipherstash/wizard` | AI-powered encryption setup |
| `@cipherstash/protect-ffi` | Native FFI bindings to the CipherStash Client SDK — the Rust core `@cipherstash/stack` encrypts and decrypts through |
| `@cipherstash/protect-ffi-darwin-arm64`<br>`@cipherstash/protect-ffi-darwin-x64`<br>`@cipherstash/protect-ffi-linux-arm64-gnu`<br>`@cipherstash/protect-ffi-linux-x64-gnu`<br>`@cipherstash/protect-ffi-linux-x64-musl`<br>`@cipherstash/protect-ffi-win32-x64-msvc` | Prebuilt per-platform binaries for `@cipherstash/protect-ffi`. Installed as optional dependencies; one is selected at load time for the host platform |
| `@cipherstash/auth` | Authentication strategies for CipherStash (napi-rs native binding, with a WASM build for edge runtimes, plus the `./next` and `./start` framework adapters) — imported from `cipherstash/cipherstash-suite` with the `stack-auth` crate it wraps |
| `@cipherstash/auth-darwin-arm64`<br>`@cipherstash/auth-darwin-x64`<br>`@cipherstash/auth-linux-arm64-gnu`<br>`@cipherstash/auth-linux-x64-gnu`<br>`@cipherstash/auth-linux-x64-musl`<br>`@cipherstash/auth-win32-x64-msvc` | Prebuilt per-platform binaries for `@cipherstash/auth`. Installed as optional peer dependencies; one is selected at load time for the host platform |
| `@cipherstash/recipher` | The TypeScript SDK on the Stack Encrypt engine (`languages/typescript/packages/recipher-js`): a napi-rs native addon over the `stack-encrypt` crate. Private and not published to npm yet; in scope for reports against the source |
| `@cipherstash/eql` | Encrypt Query Language — the PostgreSQL SQL bundle (`eql_v3` schema: domains, operators, index-term extractors) that stores and queries encrypted payloads, plus its generated TypeScript types. Applied by `stash eql install` and by the Prisma Next adapter's migrations. Released in lockstep with the `eql-bindings` Rust crate, which emits the payloads this SQL reads |

This repository also carries the source of the **`eql-bindings`** Rust crate
(`packages/eql/crates/eql-bindings`), published to crates.io and released in
lockstep with `@cipherstash/eql`. It is in scope for security reports on the
same terms as the npm packages above.

It also carries the source of six Rust crates published to crates.io,
**`stack-auth`** and **`stack-profile`** (`packages/stack-auth`,
`packages/stack-profile`) and **`stack-kms`**, **`stack-encrypt`**,
**`stack-encrypt-derive`** and **`stack-encrypt-jsonpath`**
(`packages/stack-kms`, `packages/stack-encrypt`,
`packages/stack-encrypt-derive`, `packages/stack-encrypt-jsonpath`), and of the **Go modules** at
`languages/golang` (`encrypt` and `auth`, over WASI guests built
from the stack-* crates) and `languages/golang/encrypt/encrypttest`, released
by `.github/workflows/release-golang.yml` as `languages/golang/vX.Y.Z` and
`languages/golang/encrypt/encrypttest/vX.Y.Z` tags. All of these are in scope
for security reports on the same terms as the npm packages above.

It also carries the source of three Rust crates moved from
`cipherstash/vitaminc`: **`recipher-aead`**, **`recipher-frame`** and
**`recipher-derive`** (`packages/recipher-aead`,
`packages/recipher-frame`, `packages/recipher-derive`). They define
the value types Stack Encrypt seals, how each is encoded, and how a value is
sealed.

Their crates.io releases up to 0.10.0 were published from
`cipherstash/vitaminc` under their old names. In the same order, those
old names are `vitaminc-aead`, `vitaminc-aead-frame` and `vitaminc-aead-derive`.
Under the new names they are published from this repository, by hand.

Every build made from this repository that uses `vitaminc-aead` 0.10 uses
the thin crate of that name here. That crate re-exports `recipher-aead`.
The 0.5.1 and 0.2.0-pre that some builds still reach come from crates.io. The
three crates are licensed under MIT, and are in scope for security reports
on the same terms as the npm packages above.

The source of a fourth crate, **`recipher-normalize`**
(`packages/recipher-normalize`), moved from `cipherstash/vitaminc` in the
same way. It derives the bytes an equality term is computed from. Its
crates.io releases up to 0.10.0 were published from `cipherstash/vitaminc`
under its old name, `vitaminc-normalize`.

Every build made from this
repository that uses `vitaminc-normalize` 0.10 uses the thin crate of
that name here. That crate re-exports `recipher-normalize`. A `stack-encrypt`
from crates.io uses the crates.io releases of the old names, because
`cargo publish` drops the patch that selects the thin crates.

`recipher-normalize` is licensed under MIT. It is in scope for security
reports on the same terms as the npm packages above.

The thin crates **`vitaminc-aead`** and **`vitaminc-normalize`**
are at `packages/vitaminc-aead` and `packages/vitaminc-normalize` (thin
crate paths). They only re-export the renamed crates, and are never
published.

The source of two more crates, **`vitaminc-prf`** (`packages/vitaminc-prf`)
and **`vitaminc-ore`** (`packages/vitaminc-ore`), moved from
`cipherstash/vitaminc` in the same way. They keep their names. `vitaminc-prf`
derives equality terms. `vitaminc-ore` gives each kind of value its order
encoding. Order terms are encrypted from that encoding.

Their crates.io releases up to 0.10.0 were published from
`cipherstash/vitaminc`. Every build made from this repository that uses
either crate at 0.10 uses the copy here. A `stack-encrypt` from crates.io
uses the crates.io releases, because `cargo publish` drops the patch that
selects the copies.

`vitaminc-prf` is licensed under MIT. `vitaminc-ore` is licensed under MIT
and Unicode-3.0: the Unicode licence covers its case-folding table. Both are
in scope for security reports on the same terms as the npm packages above.

The `encrypttest` module ships test builds of the
engine whose keys derive from a published seed. Those keys are not secret by
design: the package is for tests only. A way for a production client to load
a test build, or for a test build to reach ZeroKMS, is in scope.

The six stack-* crates are licensed under the PolyForm Internal Use License
1.0.0 (each crate's `LICENSE`), not the repository's MIT licence: they may be
used for internal business operations only, and not redistributed. That
includes the optional `stack-encrypt` feature of the MIT-licensed
`eql-bindings` crate, which depends on `stack-encrypt` and so is usable only
under the same terms.

The `eql-encryption-tests` Rust crate (`packages/eql/tests/encryption`) is
an unpublished test harness for these bindings. It uses real encryption with
a fake key source, executes the Rustdoc text encryption example, and provides
optional disposable PostgreSQL coverage. It adds no published package or
production service.

`e2e/migration-guide` is an unpublished npm example package, outside the
workspace release pipeline. It uses live encryption credentials and a disposable
Postgres database; its DynamoDB example persists items only in memory. It is
not a production migration service. Reports of unsafe migration guidance are
in scope as documentation/code-example issues.

> **Note on publishing.** Every package in the table above, including all
> seven `@cipherstash/protect-ffi*` packages, all seven `@cipherstash/auth*`
> packages and `@cipherstash/eql`, is published from this repository by
> `.github/workflows/release.yml`; the `eql-bindings`, `stack-auth`,
> `stack-profile`, `stack-kms`, `stack-encrypt`, `stack-encrypt-derive` and
> `stack-encrypt-jsonpath` crates are published from here by
> `.github/workflows/release-plz.yml` (the first version of each of the last
> four was, or will be, published by hand, because crates.io configures
> Trusted Publishing on an existing crate). The Go module
> is released from here by `.github/workflows/release-golang.yml`, as
> `languages/golang/vX.Y.Z` tags that `go get` fetches through the Go module
> proxy. EQL moved here at the Phase 5 cutover in
> `docs/plans/2026-08-13-eql-monorepo-absorption.md`, and the auth packages and
> the two crates at the arming PR of the stack-* crates import. Releases made
> before those moves were built elsewhere: `@cipherstash/eql@3.0.5` and earlier
> by `cipherstash/encrypt-query-language`, and `@cipherstash/auth@0.44.0` and
> the crates' `0.42.3` and earlier by `cipherstash/cipherstash-suite`.
> **Source, issues, and security reports for all of them belong here
> regardless** — that part does not depend on which pipeline built the
> artefact.
>
> **Do not trust this note for which repository published a given release.**
> Registry configuration changes without touching this file, and this note has
> been wrong before: it named `cipherstash/protectjs-ffi` as the protect-ffi
> publisher through `0.32.0`, the release that disproved the sentence. The
> provenance attestation is the authority, and it is per-release:
>
> ```
> curl -s https://registry.npmjs.org/-/npm/v1/attestations/@cipherstash%2f<pkg>@<version>
> ```
>
> Read the `workflow.repository` and `workflow.path` it returns. That names the
> repository and workflow that actually built the artefact you are reporting
> on.
>
> `scripts/__tests__/frozen-publisher-docs.test.mjs` now holds this paragraph to
> `FROZEN_PUBLISHERS` in `scripts/release-gate.mjs`. It fails if the note names
> a package the map does not freeze, or stops naming `@cipherstash/eql` while
> the map freezes it — so the next sentence here to go stale does so loudly.

**Security fixes are released for the latest release line of each package.** Security reports are welcome for any version, but fixes land in the latest release — if you are running an older major version, plan to upgrade to receive them.

All packages follow semantic versioning and undergo internal security review, automated analysis, and reproducible builds as part of our SDLC.

---

## Reporting a Vulnerability

If you believe you have found a security vulnerability in any CipherStash code, service, or dependency:

📧 **Please email: `security@cipherstash.com`**

We request that you **do not publicly disclose** the issue before we have had a chance to investigate and provide a fix.

When reporting, please include (as applicable):

- Description of the vulnerability
- Steps to reproduce
- Impact assessment or potential misuse
- Any relevant logs, PoCs, or screenshots
- Suggested remediation (if you have one)

We will acknowledge receipt within **48 hours** and provide regular updates until the issue is resolved.

---

## Disclosure & Response Policy

CipherStash follows a **coordinated responsible disclosure** process:

1. **Submit report** privately via `security@cipherstash.com`.
2. **Acknowledgement** within 48 hours.
3. **Assessment** of severity using CVSS and internal risk models.
4. **Fix development** and patch release in a private branch.
5. **Coordinated disclosure**, including:
   - New patch release(s)
   - Security advisory on GitHub
   - Credit to reporter (optional)

We will never take legal action against good-faith security researchers who follow this policy.

---

## Scope

The following are **in scope**:

- The `cipherstash/stack` GitHub repository
- All npm packages listed under Supported Packages above — scope follows the source, not the release pipeline (see the note on publishing)
- CipherStash Stack cryptographic implementations, configuration layers, and CLI tooling
- Key-handling, authenticated encryption behaviour, JSON/JSONB field-level encryption flows
- Documentation or code examples that could lead to insecure usage
- CipherStash’s internal infrastructure
- CipherStash Proxy, ZeroKMS, or other backend products

The following are **out of scope**:

- Example applications in the `languages/typescript/examples` dir (though we are still grateful for any relevant disclosures there)
- Social engineering, physical attacks, or denial-of-service
- Attacks requiring privileged access to developer machines or CI/CD infrastructure

---

## Security Guidelines for Contributors

To maintain a strong security posture, contributors MUST:

### ⚙️ Follow cryptographic safety rules
- Do **not** modify cryptographic primitives without prior discussion
- Avoid introducing new crypto dependencies without prior discussion
- Never check in test keys, secrets, or example credentials

### 🛡 Coding & dependency hygiene
- Avoid adding dependencies unless necessary
- Keep dependencies updated and vetted
- Use TypeScript for all new code
- Ensure all code paths that handle keys or encrypted data include type-safe boundaries

### 🔍 Testing & review
- Submit PRs with tests covering edge cases and misuse-resistant behaviour
- Flag any changes involving key derivation, key wrapping, AAD, or encryption modes for mandatory security review
- Do not merge PRs that downgrade security controls or introduce unsafe defaults

---

## CI/CD Supply-Chain Hardening

This repo applies a set of supply-chain controls sourced from
[lirantal/npm-security-best-practices](https://github.com/lirantal/npm-security-best-practices):
a post-install script policy, a 7-day dependency cooldown (pnpm
`minimumReleaseAge`, mirrored by Dependabot's cooldown), exotic-dependency
blocking (`blockExoticSubdeps`), frozen-lockfile CI, registry pinning, and
CODEOWNERS coverage of supply-chain-critical paths. These controls are
validated by `e2e/tests/supply-chain.e2e.test.ts` so silent regressions fail
CI. See `skills/stash-supply-chain-security/SKILL.md` for the full guide.

The `release.yml` workflow publishes packages to npm using OIDC trusted
publishing (`id-token: write`). There is no long-lived `NPM_TOKEN` — the
workflow deliberately avoids one, and setting one would bypass trusted
publishing. `release-plz.yml` publishes the `eql-bindings` crate and the stack-* crates to
crates.io over the same token exchange, and likewise carries no
`CARGO_REGISTRY_TOKEN`.
Both bind to a *workflow filename* at the registry, so renaming either file
silently invalidates its publisher configuration.

`scripts/__tests__/workflow-publish-permissions.test.mjs` classifies every job
that may mint an OIDC token. Publishers and named non-publishing exchanges are
kept in separate lists, but the jobs holding `id-token: write` are asserted
against their union in a single equality; the separate lists feed separate
predicates (only publishers' workflows have their sibling jobs held read-only).
The jobs that may write to the repository are a reviewed allowlist that includes
every OIDC holder. The distinction matters because OIDC is a transport, not itself a
publishing capability, so a job that exchanges it for anything other than a
registry credential is listed apart from the publishers. Every grant remains
per job, never at workflow level, and any new holder or writer must be
justified in the same diff.

[GitHub Actions cache poisoning is a known attack][1] against credential-bearing
workflows. The mechanism is:

- A lower-privileged workflow run plants a malicious entry under a deterministic
  cache key
- A privileged workflow restores a cache from that deterministic cache key
- The malicious entry is executed by the privileged workflow, and secrets
  are exfiltrated

We mitigate this by:

- Explicitly disabling all caching in every workflow that publishes an artefact
  — `release.yml`, the reusables it calls (`_build-ffi-artifacts.yml`,
  `_build-eql-sql.yml`, `_build-eql-docs.yml`), `release-plz.yml`,
  `release-postgres-eql-image.yml` and `release-golang.yml`
- Automated checks for disabled caching on high-risk workflows
  (`scripts/lint-no-workflow-caching.mjs`), working from an allowlist of audited
  actions rather than a denylist of cache actions — so an action it has never
  seen is a finding by default. The cost is accepted: four EQL release jobs
  and the Go release's build job compile Rust with no cache restore.

[1]: https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/

---

## Questions?

For general questions about CipherStash security practices (not security incidents), contact:

📧 **support@cipherstash.com**

For vulnerability disclosures:

📧 **security@cipherstash.com**

---

Thank you for helping keep the CipherStash ecosystem secure.
