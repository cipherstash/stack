This is the CipherStash Stack repository (`cipherstash/stack`) - End-to-end, per-value encryption for JavaScript/TypeScript with zero‑knowledge key management (via CipherStash ZeroKMS). Encrypted data is stored as EQL JSON payloads; searchable encryption is currently supported for PostgreSQL.

## Prerequisites

- **Node.js**: >= 24 (enforced in `package.json` engines)
- **pnpm**: 10.33.2 (this repo uses pnpm workspaces and catalogs)
- Internet access to install the prebuilt native module `@cipherstash/protect-ffi`

If running integration tests or examples, you will also need CipherStash credentials (see Environment variables below).

## Building and Running

### Install

```bash
pnpm install
```

### Build all packages

```bash
pnpm run build
# or only JS libraries
pnpm run build:js
```

Under the hood this uses Turborepo to build `./languages/typescript/packages/*` with each package's `tsup` configuration.

### Dev/watch

```bash
pnpm run dev
```

### Tests

- Default: run package tests via Turborepo

```bash
pnpm test
```

- Filter to a single package (recommended for fast iteration):

```bash
pnpm --filter @cipherstash/stack test
pnpm --filter @cipherstash/nextjs test
```

Tests use **Vitest**. Many tests talk to the real CipherStash service; they require environment variables. Some tests (e.g., lock context) are skipped if optional tokens aren't present.

### Environment variables required for runtime/tests

Place these in a local `.env` at the repo root or specific example directory:

```bash
CS_WORKSPACE_CRN=
CS_CLIENT_ID=
CS_CLIENT_KEY=
CS_CLIENT_ACCESS_KEY=

# Optional – enables identity-aware encryption tests
USER_JWT=
USER_2_JWT=

# Logging (plaintext is never logged by design)
STASH_STACK_LOG=debug|info|error  # default: error (errors only)
```

If these variables are missing, tests that require live encryption will fail or be skipped; prefer filtering to specific packages and tests while developing.

## Repository Layout

Every npm package except EQL lives under `languages/typescript/`: packages in `languages/typescript/packages/`, example apps in `languages/typescript/examples/`. The root `packages/` holds Rust crates only: the stack-* crates and EQL's subtree. The Go module is `languages/golang/`. The repository root is the root of the Cargo workspace and of mise (`Cargo.toml`, `Cargo.lock`, `mise.toml`), and the JavaScript root stays there too: `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `turbo.json`, `.changeset/`, `biome.json`, `tsconfig.json` and `vitest.shared.ts`.

- `languages/typescript/packages/stack`: Main package (`@cipherstash/stack`) containing the encryption client and all integrations
  - Subpath exports: `@cipherstash/stack`, `@cipherstash/stack/identity`, `@cipherstash/stack/schema`, `@cipherstash/stack/eql/v3`, `@cipherstash/stack/v3`, `@cipherstash/stack/types`, `@cipherstash/stack/dynamodb`, `@cipherstash/stack/encryption`, `@cipherstash/stack/errors`, `@cipherstash/stack/adapter-kit`, `@cipherstash/stack/wasm-inline`, `@cipherstash/stack/diagnostics` (the Drizzle and Supabase integrations moved to their own packages — see below)
- `languages/typescript/packages/cli`: The `stash` CLI — auth, init, encryption schema, and database setup (`stash eql install`). Has its own `AGENTS.md`.
- `languages/typescript/packages/wizard`: AI-powered encryption setup (`@cipherstash/wizard`)
- `languages/typescript/packages/migrate`: Plaintext-to-encrypted column migration (`@cipherstash/migrate`) — resumable backfill, per-column state
- `languages/typescript/packages/manage`: Management SDK (`@cipherstash/manage`) — access keys, actors, members, devices, OIDC providers, workspaces, keysets and clients, over CTS and ZeroKMS. Two entries: the root (methods return a `Promise` of `{ data }` or `{ failure }`) and `./effect` (methods return Effects); built on Effect 4, a regular dependency. Authentication is `@cipherstash/auth` (`workspace:*`), with nothing about tokens redefined here: the option is `authStrategy`, as in `@cipherstash/stack`, it defaults to `AutoStrategy.detect()` on the first call, and the package root is loaded only then, so a client given a strategy never loads the native binding. **`src/generated/` is generated and committed**: `openapi/*.json` are snapshots of the two upstream OpenAPI documents (`pnpm --filter @cipherstash/manage run spec:fetch` refreshes them), `openapi/surface.mjs` must classify every upstream operation as an SDK method or as excluded with a reason, and `pnpm --filter @cipherstash/manage run codegen` runs `@effect/openapi-generator` over the result. Codegen fails on an unclassified operation, and the package's `test` reruns the generator and fails when the committed output is stale. The typed errors and the reading of error bodies the documents do not describe are hand-written in `src/errors.ts` and `src/client.ts`.
- `languages/typescript/packages/stack-prisma`: Prisma Next integration (`@cipherstash/stack-prisma`) — searchable field-level encryption for Postgres. **EQL v3 only**: per-domain constructors (`cipherstash.TextSearch()` / `text()` / `bigIntOrd()` / …) and `cipherstashFromStack` (the `./v3` and `./stack` entries). The EQL v2 surface was removed — the adapter's baseline migration installs the EQL v3 bundle only (works on Supabase as a non-superuser)
- `languages/typescript/packages/stack-drizzle`: Drizzle ORM integration (`@cipherstash/stack-drizzle`), depends on `@cipherstash/stack` — **EQL v3 only**, on the package root (the v2 surface was removed and the old `./v3` subpath collapsed into `.`). Split out of `@cipherstash/stack`.
- `languages/typescript/packages/stack-supabase`: Supabase integration (`@cipherstash/stack-supabase`), depends on `@cipherstash/stack` — **EQL v3 only**: `encryptedSupabase` is the v3 factory (`encryptedSupabaseV3` remains as a `@deprecated` alias). Split out of `@cipherstash/stack`. Two entries: the package root (native engine, Node) and `./wasm-inline` (WASM engine, edge — ESM-only, and declared-`schemas` only since it carries no Postgres driver).
- `languages/typescript/packages/nextjs`: Next.js helpers and Clerk integration (`./clerk` export)
- `languages/typescript/packages/utils`: Shared config (`utils/config`) and logger (`utils/logger`)
- `languages/typescript/packages/bench`: Performance / index-engagement benchmarks (private, not published)
- `languages/typescript/packages/protect-ffi`: Native FFI bindings to the CipherStash Client SDK (`@cipherstash/protect-ffi`) — the Rust core that `languages/typescript/packages/stack` encrypts and decrypts through, absorbed from `cipherstash/protectjs-ffi`. Contains a **nested Cargo workspace** (`crates/`) and six per-platform binary packages under `platforms/*`, each published as `@cipherstash/protect-ffi-<platform>` and linked here via `workspace:*`. Also holds the repo's live FFI integration suite at `integration-tests/` — a private workspace member (`@cipherstash/ffi-integration-tests`) enrolled by its own literal entry in `pnpm-workspace.yaml`, needing Docker and credentials, and deliberately carrying **no `test` script** so `pnpm test` cannot reach it. See the "Working on protect-ffi" notes below before touching it — its default `test` and `build` are deliberately Rust-free.
- `packages/eql`: The Encrypt Query Language subtree — the SQL bundle that stores and queries encrypted payloads — absorbed from `cipherstash/encrypt-query-language`. **The directory is the subtree root, not the package.** It was imported at a *verbatim prefix* so its repo-root-relative paths (mise tasks, `Doxyfile`, `sync-generated.mjs`) keep resolving, which puts the npm package `@cipherstash/eql` two levels down at `packages/eql/packages/eql` — the same shape as `languages/typescript/packages/protect-ffi/platforms/*`, and enrolled the same way, by an explicit `packages/eql/packages/*` glob in `pnpm-workspace.yaml`. The subtree root deliberately carries no `package.json`. Also contains a **nested Cargo workspace** at `packages/eql/crates/` (`eql-bindings`, published in lockstep with the npm package, plus `eql-domains` / `eql-codegen` / `eql-tests-macros`, which are not), a SQLx test crate at `packages/eql/tests/sqlx`, an unpublished encryption test crate at `packages/eql/tests/encryption` (real encryption with a fake key source, the executable Rustdoc example at `packages/eql/crates/eql-bindings/src/encryption/example.rs`, the Rust examples of `packages/eql/crates/eql-bindings/README.md` run as doctests, plus optional PostgreSQL coverage), an ~900-line `mise.toml` task surface, its own `AGENTS.md`, and `docs/`. See the "Working on EQL" notes below before touching it.
  **Repository ownership:** EQL now lives in `cipherstash/stack`. File and update
  EQL issues in this repository, never in the historical
  `cipherstash/encrypt-query-language` repository. Old upstream issue and PR
  links are provenance only.
- `packages/stack-auth`, `packages/stack-profile`, `packages/stack-kms`, `packages/stack-encrypt`, `packages/stack-encrypt-derive`, `packages/stack-encrypt-jsonpath`, `packages/stack-guest-abi`: The Rust crates imported from `cipherstash/cipherstash-suite` with their history, and one added here — `stack-auth` and `stack-profile` (published to crates.io, one version group), `stack-kms` (published to crates.io from 0.1.0, its own version group, re-exported by `stack-encrypt` as `stack_encrypt::kms`), `stack-encrypt` and `stack-encrypt-derive` (published to crates.io from 0.1.0, one version group; `eql-bindings`' `stack-encrypt` feature depends on them from the registry), `stack-encrypt-jsonpath` (the JSONPath grammar of the JSON index and the SQL/JSON path predicate grammar its `match` operator reads, moved out of `stack-encrypt` so the derive can check a field's declared paths, and `predicate!` a predicate's text, at compile time; in the `stack-encrypt` version group, re-exported at `stack_encrypt::index::json`; its first version is published by hand, as the others' were, before Trusted Publishing can take it), and `stack-guest-abi` (`publish = false`). They are the members of the **root Cargo workspace**, with the three AEAD crates, `recipher-normalize`, `vitaminc-prf`, `vitaminc-ore`, the two thin crates and the three node binding crates below. See "Working on the Rust crates".
- `packages/recipher-aead`, `packages/recipher-frame`, `packages/recipher-derive`: the AEAD crates, imported from `cipherstash/vitaminc` with their history at the code of their crates.io 0.10.0 release (`docs/plans/2026-11-14-move-vitaminc-aead-into-the-stack.md`). They define the value types Stack Encrypt seals and the transport frame. The storage profile is in `recipher-frame`. Its storage corpus is `testdata/storage-v1.json`. The `Encrypt` and `Decrypt` derive macros are in `recipher-derive`. In vitaminc their old names were `vitaminc-aead`, `vitaminc-aead-frame` and `vitaminc-aead-derive`, and the renamed crates stay at version 0.10.0. All three keep the MIT licence and are members of the root workspace. They are publishable, but merging publishes nothing: `release-plz.toml` lists them with `release = false` and `publish = false`. The owner publishes each first release by hand, in this order: `recipher-derive`, then `recipher-aead`, then `recipher-normalize` and `recipher-frame`. `tests-crates.yml` packages the four together with `cargo publish --dry-run`. Their tests read the cross-language value conformance corpus at `conformance/recipher-aead/value-conformance.json`. vitaminc's checks on them run here. They are the storage corpus append-only check (`storage-corpus.yml`), the Kani proofs of the storage reader (`kani.yml`), and mutation testing (`mutants.yml`). `cargo deny` and `cargo vet` check their dependency graph only (`supply-chain-recipher-aead.yml`, config in `supply-chain/recipher-aead/`); the rest of the workspace is #1842. See "Working on the Rust crates".
- `packages/recipher-normalize`: the equality normalization crate, imported from `cipherstash/vitaminc` with its history at the code of its crates.io 0.10.0 release, the way the AEAD crates were. It gives each scalar kind that can be indexed for equality a domain label and the bytes an equality term is derived from. `stack-encrypt`'s equality index uses it, and so do `vitaminc-prf` (its `normalize` feature) and `vitaminc-ore`. In vitaminc its old name was `vitaminc-normalize`. It keeps the MIT licence and is a member of the root workspace. It is publishable like the AEAD crates, with `release = false` and `publish = false` in `release-plz.toml`. Its tests, rustdoc and the mutants gate run here as for the AEAD crates. `supply-chain-recipher-aead.yml` checks it with them.
- `packages/vitaminc-aead`, `packages/vitaminc-normalize`: thin crates under the old names. Each only re-exports `recipher-aead` or `recipher-normalize`. The `vitaminc` umbrella crate comes from crates.io and depends on `vitaminc-aead` 0.10. `vitaminc-prf` and `vitaminc-ore` are in this repository, and depend on `vitaminc-aead` and `vitaminc-normalize` by path, so they build on the thin crates. Stack Encrypt passes all of them the renamed crates' types. Every Cargo workspace that resolves those crates has a `[patch.crates-io]` table. The table points the old names at the thin crates, so there is one set of types (see "Working on the Rust crates"). The thin crates are `publish = false`: they are never published. Delete them once no crate depends on the old names.
- `packages/vitaminc-prf`, `packages/vitaminc-ore`: vitaminc's term crates, imported from `cipherstash/vitaminc` with their history at the code of their crates.io 0.10.0 release, the way `recipher-normalize` was. `vitaminc-prf` derives equality terms (its `normalize` feature derives them over `vitaminc-normalize`, the thin crate). `vitaminc-ore` gives each kind that can be ordered its order encoding, and the scheme traits that `clww-ore` and `ore-rs` implement. `stack-encrypt` uses both. They keep their crates.io names, because `vitaminc-hmac`, `clww-ore` and `ore-rs` stay on crates.io and depend on them. Their dependencies on `vitaminc-aead` and `vitaminc-normalize` resolve to the thin crates. `vitaminc-prf` keeps the MIT licence; `vitaminc-ore` keeps `MIT AND Unicode-3.0`, with `UNICODE-LICENSE.txt` for its case-folding table. Both are members of the root workspace. Both are `publish = false`, with `release = false` in `release-plz.toml`. Every Cargo workspace that resolves them lists them in its `[patch.crates-io]` table. Their tests, rustdoc, the mutants gate and `supply-chain-recipher-aead.yml` run here as for `recipher-normalize`. `vitaminc-ore`'s trybuild snapshots (`tests/ui`) record the diagnostics of the Rust the root `mise.toml` pins. See "Working on the Rust crates".
- `languages/typescript/packages/auth`, `languages/typescript/packages/profile`, `languages/typescript/packages/stack-auth-wasm`: The node bindings of those crates. `@cipherstash/auth` (napi-rs v2) and its six `platforms/*` packages are published to npm from this repository by `release.yml` (`auth-artifacts`, `publish-auth`); a change to what it ships, the `stack-auth` crate included, needs an `@cipherstash/auth` changeset (`require-auth-npm-changeset.yml`). `@cipherstash/profile` and its platforms are private and never published; `@cipherstash/stack-auth-wasm` is private and builds the wasm that `@cipherstash/auth` ships. Their `build` and `test` scripts never invoke cargo; `build:native`, `build:debug` and `test:cargo` do. `@cipherstash/auth` also ships two pure-JS framework adapters over the wasm `OidcFederationStrategy`: `./next` (Next.js App Router, hands the token to the render on a request header) and `./start` (TanStack Start: `csFederateCurrent` is called inside a function middleware the app declares itself, which hands the token to the server function through `next({ context })`; `@tanstack/react-start` is an optional peer loaded only by that entry).
- `languages/typescript/packages/recipher-js`: `@cipherstash/recipher`, the TypeScript SDK on the Stack Encrypt engine (design: `docs/plans/2026-11-22-recipher-typescript-sdk.md`). **Private and unpublished**: it has no platform packages and no release job yet, so it must stay `"private": true` (a public manifest would be published by `changeset publish` on merge) and takes no changeset. Its Rust is **two crates** in a **detached Cargo workspace** with its own `Cargo.lock`. The root workspace names its members, so it needs no `exclude` entry there; leave the root `Cargo.toml` alone, because a change to it starts every stack-* crate workflow. The two crates: `crate/` (crate `recipher-js`, napi-rs 3), which defines the `Cipher`, `Keyset`, `Ciphertext`, and `Json` classes the package exports, runs every operation through the engine, and reads and builds JavaScript values only through the value bridge beside it, `value-napi/` (crate `recipher-value-napi`, a copy of vitaminc's `vitaminc-aead-napi` 0.10.0, unpublished, with a detached test addon workspace of its own at `value-napi/tests/addon` and vitaminc's value conformance corpus at `value-napi/tests/testdata`; Biome does not check that directory). The bridge converts JSON documents too. `JsRef::to_json` writes a JavaScript value as a document's JSON text, with the JavaScript number rules. `JsBuilder::build_json` builds a decrypted document. The addon's `json.rs` contains only the `Json` class, and passes the text to the engine's `JsonPlaintext`. A test fails if it links `eql-bindings` or reaches the engine's `test-support` with its default features. `@napi-rs/cli` v3 builds it (`build:debug`, `build:native`) and writes its generated TypeScript declarations to the committed `native.d.ts`; CI fails when the build changes that file. Each native method returns the package's `Result` itself, and its public signature is written in Rust (napi-rs's `ts_type`, `ts_args_type` and `ts_return_type` attributes, with `native-header.d.ts` as the generated file's header), so `native.d.ts` is the public type: never add a TypeScript wrapper or hand-written interface over a native class. The TypeScript (`src/`) contains only `Result`, `RecipherError`, the loader, stand-ins for a build that did not load, and the types that the generated signatures name. The loader is `src/binding.ts`. The loader gives the addon the `Ok`, `Err`, and `RecipherError` classes. The types are in `src/kinds.ts` and `src/value-types.ts`. `native.d.ts` imports those types, so a module that `native.d.ts` imports from must never load the addon. If one did, the declarations would import themselves. The declaration build of tsup would then fail. Two kinds of call throw: a method called without its object (#1801), and `new` on a class whose type has no constructor (`Cipher`, `Keyset`, `Ciphertext`, and the wrapper classes, which an application makes with `RcDate.from(text)` and the like, each returning a `Result`). Every other call returns or resolves to a `Result`. Its `build` (tsup) and `test` (the suites in `__tests__/unit` and `tsc` over `src`, the tests and `type-tests`) never run cargo; `build:debug` (the addon with the deterministic test cipher behind `@cipherstash/recipher/testing`), `build:native`, `test:addon` (the suites that load `recipher.node`) and `test:cargo` do. `.github/workflows/tests-recipher-js.yml` runs all four, and fmt and clippy over the value bridge's test addon by its manifest: `tests.yml`'s live jobs skip a change that touches only this package, so apart from that file's ungated lint and repo checks it is the only workflow such a change runs. One Dependabot cargo entry covers both lockfiles, and `scripts/__tests__/recipher-js-lock-parity.test.mjs` fails when they resolve different napi or vitaminc crates.
- `languages/golang`: The Go module — the SDK `encrypt` with its generated-code support `encrypt/gensupport`, its test package `encrypt/encrypttest` (context assertions, and `NewClient`: an offline client over the deterministic test builds, for an application's tests; a **nested Go module** of its own, so only a program that imports it downloads those builds, requiring the SDK at the zero pseudo-version with `replace ../..` in the tree, and `NewClient` fails when the two are at different versions) the policy packages `encrypt/policy` and `encrypt/policy/protosource`; the frame codec `encrypt/frame` and its value types `encrypt/value`; the credential package `auth`; the generator `stashgen` and its command `cmd/stashgen`; and `internal` (the shared guest plumbing, the `record` wire model, and `wasmtestrun`, the wazero runner that `wasm:auth-guest:test` runs the auth guest's wasm32 tests under). `encrypt/frame` encodes and decodes the bytes that the Go module exchanges with its guests, and the storage profile; it was vitaminc's Go package `vcffi`. `encrypt/value` declares the value types that the codec reads and writes (`Date`, `Decimal`, `Int128`, `Uint128`, `UUID`, `Object` and the rest); it was vitaminc's `vcvalue`, and imports nothing outside the standard library. `encrypt` names those types with aliases (`encrypt.Date` is `value.Date`), and `encrypt.Encryptable` and `encrypt.Encoder` are aliases of `frame`'s. The Rust crate `recipher-frame` implements the same encodings. The tests of `encrypt/frame` check it against `conformance/recipher-aead/value-conformance.json` and `packages/recipher-frame/testdata/storage-v1.json`. A wazero host with no cgo. Its two WASI guests (`encrypt/guest`, `auth/guest`) are detached Cargo workspaces built by `mise run wasm:guest:build` and `mise run wasm:auth-guest:build`; `mise run wasm:guest:build:deterministic` and `wasm:guest:build:eql:deterministic` build the seeded TEST builds into `encrypt/encrypttest/wasm`, which `encrypttest` embeds and the hermetic Go tests read; the `.wasm` files are gitignored. The stack-encrypt guest has a second build with the EQL types (`mise run wasm:guest:build:eql`, cargo feature `eql`, linking `eql-bindings` by path; `wasm:guest:build:eql:deterministic` is its test build), embedded by `encrypt/eql` and registered on import, so a program whose generated code names an EQL type runs it (ADR-0007, amended). `encrypt/eql`'s types and `Types` table are generated from the EQL catalog by `eql-codegen` (`eql_gen.go`, written by `mise run types:generate` in `packages/eql` and drift-gated by `types:check` and `cargo test -p eql-codegen`). Generated `*_stash.go` files are committed and CI fails when `go generate ./...` changes one. Releases are cut by hand with `.github/workflows/release-golang.yml` (`gh workflow run release-golang.yml -f version=X.Y.Z[-pre] --ref <branch>`): because the guests are gitignored on main and Go fetches a version as the files committed at its tag, the workflow builds them, commits them on a release-only commit no branch points at, with `encrypt/encrypttest/go.mod` pinned to the SDK version by `scripts/go-release-pin-encrypttest.sh` (run in `build` and in `publish`), tags it `languages/golang/vX.Y.Z` and `languages/golang/encrypt/encrypttest/vX.Y.Z` (the workflow's `MODULES`) and pushes the tags alone, then attaches the EQL v4 SQL bundle to the GitHub release. The ref must carry the EQL v4 bundle, or the build stops at "Build the EQL SQL bundles". `scripts/go-release-version.mjs` refuses, before anything is built, every version Go would refuse (non-canonical semver, `+build` metadata, a v2+ major on a module path with no `/vN` suffix, a version shaped like a pseudo-version), and a final version dispatched from anywhere but `main`. A pre-release may come from a branch. The build job also refuses a version the Go proxy already lists in `@v/list`, which catches a tag deleted after the proxy fetched it; it never asks the proxy for the version itself before the tag exists, because the proxy would cache "not found" for up to 30 minutes and `verify` would fail after the push. The build checks the `Cargo.lock` of the EQL workspace and both guest workspaces with `--locked` first, since none of those builds passes it. It runs in a job with no write token and hands the guests to a `publish` job that holds `contents: write` and runs only git and gh. `publish` fetches the commit with plain unauthenticated git rather than `actions/checkout`, whose `token` input defaults to the job's writable token, and refuses a release commit whose tree is not the one the build tested. `publish` takes the paths it commits from the workflow's fixed `GUESTS` list, never from the artifact, and refuses a `guests.sha256` that is not exactly one SHA-256 line for each of those five guests (the three production guests and the two test builds `encrypttest` embeds): the build job runs third-party code after writing that manifest, so a path read from it could put any file on the tag (`scripts/__tests__/go-release-artifact.test.mjs`). The release page's notes are the version's `## [X.Y.Z]` section of `languages/golang/CHANGELOG.md`, taken by `scripts/go-release-notes.mjs` in a `notes` job that runs no third-party code and that `build` waits for: a version with no section, or an empty one, is refused before anything is built, so write the section before dispatching. A version is immutable once the Go proxy has fetched it, so a tag is never moved or deleted: if `publish` or `verify` fails after the tag is pushed, use "Re-run failed jobs" on the same run, which keeps a tag that run pushed and creates or completes the release; a new dispatch of the same version is refused. Never tag a main commit by hand: `go get` would fetch a module with no guests. `encrypt/example` is a third nested module, never tagged: it requires both modules as an application does. `examples/s3` is a fourth, also never tagged: it encrypts S3 object bodies with a plain `encrypt` field through the AWS SDK for Go v2, and `mise run go:example:s3` runs its tests end to end against S3Mock in Docker (they skip in CI, which has no bucket). `./...` stops at a nested module, so `scripts/go-binding-test.sh`, `go:lint` and the generated-code check find each `go.mod` and run in its directory.
- `e2e/*`: Cross-package end-to-end tests (package managers, supply chain, Prisma example README)
- `e2e/migration-guide`: Unpublished, separately installed npm examples for the Protect/EQL v2 to Stack/EQL v3 guide. See its README before running; Postgres requires a disposable database and DynamoDB persistence is in memory.
- `languages/typescript/examples/*`: Working apps (basic, prisma, supabase-worker)
- `docs/plans/*`: Internal design plans. User-facing documentation lives at https://cipherstash.com/docs (not in this repo).
- `skills/*`: Agent skills (`stash-cli`, `stash-encryption`, `stash-indexing`, `stash-deployment`, `stash-zerokms`, `stash-auth`, `stash-postgres`, `stash-edge`, `stash-drizzle`, `stash-dynamodb`, `stash-supabase`, `stash-prisma`, `stash-managed-platforms`, `stash-supply-chain-security`)

## Working on protect-ffi

`languages/typescript/packages/protect-ffi` carries one of this repo's three Cargo workspaces (the
others are the root workspace, for the stack-* crates, and `packages/eql`), and its scripts are split so a Rust toolchain
stays optional for everyone else.

- **The default `test` and `build` never invoke cargo.** Root `pnpm test` runs
  `turbo test --filter './languages/typescript/packages/**' --filter
  './packages/**'`, which reaches this package — so a cargo
  process on that path is a Rust toolchain on every contributor's machine.
  `test` is the JS chain; `build` is `tsc`.
- **CI does build the binding, in the jobs that need it.** That is the limit of
  the rule above: it keeps cargo off the *scripts*, not out of the pipeline.
  Absorbing protect-ffi turned `lib/`, `index.node` and `dist/wasm/**` from
  tarball contents into build outputs, so every job that encrypts, decrypts, or
  typechecks against the package builds them first via
  `.github/actions/build-ffi-binding` — passing `wasm: 'true'` only where the
  job loads the real WASM build, which is the minority and costs a second cargo
  build against wasm32. The action caches `index.node` on a content hash of the
  Rust inputs, so a PR touching no Rust pays a restore rather than a compile.
  **A new job that runs live encryption needs this step** — without it the
  failure is `Cannot find module '.../protect-ffi-linux-x64-gnu/index.node'`,
  reported once per test rather than once per job.
  `scripts/__tests__/ffi-binding-step-order.test.mjs` holds both halves of this:
  every job that receives a `CS_*` credential must build the binding, and the
  `require-cs-secrets` pre-flight must come first. Both scan the workflow
  directory rather than a list, so a new job is covered the day it lands.
- **Rust checks live behind `test:cargo`** (`cargo test --locked` + `cargo fmt
  --check`) and `mise run lint:rust` (clippy, host and wasm32). `build:native`
  carries `cargo build --release`.
  **`--locked` is on the CHECK and deliberately not on the builds.** Nothing in
  this repo passed it at all until the #915 follow-up, and the bill came due
  through `sync-lockstep-versions.mjs`: it rewrites `eql-bindings`'s crate
  version on every lockstep bump, `languages/typescript/packages/protect-ffi` depends on that crate
  by path, so its `Cargo.lock` records the version — and nothing updated it.
  After the 3.0.5 bump `cargo metadata --locked` exited 101 while every cargo
  command in CI regenerated the lock in memory, built against the regenerated
  one and threw it away with the runner. Nothing went red. `build:native` is a
  documented local command, and a contributor who has just edited `Cargo.toml`
  regenerates the lock on their next build, legitimately — `--locked` there is
  a failure at the end of a compile. The check answers the same question on the
  same commit without standing in front of a build.
  `src/lintWiring.test.ts` holds this: every cargo script reachable from
  `test:cargo` must carry `--locked` or be exempted with a reason, and the one
  exemption (`cargo fmt`, an external subcommand that resolves nothing and
  forwards the flag to rustfmt) expires if it ever stops applying.
- **`src/lintWiring.test.ts` enforces the split**: no `test:*` script may be
  unreachable from both entry points, nothing cargo may be reachable from
  `test`, and every cargo check must be reachable from `test:cargo`. A check
  nothing invokes reads exactly like a check that passes — that is why the file
  exists.
- **Do not write `pnpm run <script> -- --flag`.** npm strips the `--`; pnpm
  forwards it verbatim, and these scripts end in `> cargo.log`, so the flag
  lands after the redirect and cargo rejects it. lintWiring asserts this too.
- **`lib/` is the package `main` and is generated**, so a workspace consumer
  resolves an empty package until `build` has run. `turbo.json` carries a
  `@cipherstash/protect-ffi#build` override declaring `outputs: ["lib/**"]`;
  without it Turbo caches the repo-wide `dist/**` and a cache hit restores
  nothing while reporting success.
- **Three WASM declaration files are tracked** (`dist/wasm/*.d.ts`) so stack's
  declaration build resolves `@cipherstash/protect-ffi/wasm-inline` without
  Rust. Everything else under `dist/` stays ignored. The re-inclusion chain
  spans the root `.gitignore`, the package's own, and a `.gitignore` wasm-pack
  generates — see the comments in each.
- **Publishing has moved here, and the path is proven.** npm trusted publishing
  for all seven packages is repointed at this repo, bound to `release.yml`, so
  write changesets for them normally. `@cipherstash/protect-ffi@0.32.0` was
  published from here: its SLSA provenance names
  `https://github.com/cipherstash/stack` and `.github/workflows/release.yml`,
  which is the only evidence that settles it —

  ```
  curl -s https://registry.npmjs.org/-/npm/v1/attestations/@cipherstash%2fprotect-ffi@0.32.0
  ```

  This paragraph said the opposite until 2026-08-20. It was written while
  0.31.0 was newest and true then; 0.32.0 landed and nothing brought the
  sentence with it, so "treat the path as configured rather than proven"
  outlived the release that proved it. Check the registry before repeating a
  claim about what has or has not shipped. The remaining steps live in
  `docs/plans/2026-08-04-protect-ffi-monorepo-absorption.md`, Phase 4.
- **A `.md.deferred` changeset is now a CI failure, having briefly been inert.**
  The parking convention and the `lint-no-ffi-changeset` guard that enforced it
  are both gone — `e77bfcec` retired the guard and renamed the two files parked
  at the time in one commit, and they released in
  `@cipherstash/protect-ffi@0.32.0`. A file still carrying that suffix is
  invisible to `@changesets/read`, so whatever it describes would ship with an
  empty changelog entry and nothing in `changeset version` or `changeset
  publish` would say so.
  **Before renaming one back, check whether it has already released** — a
  long-lived branch cut before the cutover still carries both files, and
  reactivating them there republishes a shipped entry and re-bumps the package
  for a change two versions old. Delete in that case; `git mv` back to `.md`
  only if it is genuinely unreleased.
  `scripts/__tests__/no-parked-changesets.test.mjs` fails on a parked file
  either way, and also fails if the retired guard is reinstated alongside it —
  the two rules contradict each other, and a half-retired convention is what
  produces a parked file in the first place.
- **The pipeline that publishes them.** `release.yml` asks
  `scripts/release-gate.mjs` which committed versions are missing from npm; if
  any FFI one is, `_build-ffi-artifacts.yml` compiles the six platforms with an
  explicit `CARGO_BUILD_TARGET` each, packs all seven tarballs, and
  `publish-ffi` publishes the six platform packages **before** the wrapper and
  tags all seven — because `changeset publish` packs from the workspace, where
  `index.node` does not exist, and tags only what it published itself. Nothing
  fires unless a committed version is absent from the registry, so a push that
  bumps nothing is a no-op for all seven. `ffi-preflight.yml` is the dry run
  (`changeset publish` has no `--dry-run`); dispatch it against the Version
  Packages branch before merging a release that moves an FFI version.
  **The `release` job waits for npm to list all seven** (and the seven
  `@cipherstash/auth` packages `publish-auth` publishes the same way) before
  `changeset publish`, through `scripts/wait-for-npm-versions.mjs`. npm lists
  a publish minutes after accepting it, and `changeset publish` publishes any
  version npm does not list yet a second time — with `restricted` access, so
  npm refuses it with E402 and the job fails. That happened to protect-ffi
  0.33.0 and @cipherstash/auth 0.44.1 before the wait existed.
- **Trusted publishing binds to (repository, workflow filename).** Keep
  `release.yml` as the single npm entry point; a rename silently invalidates all
  seven publisher configurations. Each one must also list `npm publish` under
  **Allowed actions** — npm made that field required for configurations created
  after 2026-05-20, and a stage-only setting reads as configured while failing
  every `npm publish`. Check with `npm trust list <pkg>`.

### The `integration-tests/` suite

`languages/typescript/packages/protect-ffi/integration-tests/` is 19 files of **live** coverage —
encrypt/decrypt, lock context, keysets, JS auth strategies, JSON SteVec,
Postgres (EQL v2 *and* v3), and a WASM round trip — and it is the only place
several of those paths are exercised at all. It needs three things a normal
`pnpm test` does not have: **Docker**, **CipherStash credentials**, and **both
EQL versions installed** in the database.

- **It is a pnpm workspace member, and `pnpm test` must never reach it.** Named
  literally in `pnpm-workspace.yaml` (the `languages/typescript/packages/*` glob is one level deep and
  stops short of it), so its dependencies come from the repo lockfile:
  `@cipherstash/eql` at `workspace:^`, `@cipherstash/protect-ffi` at
  `workspace:*`, `@cipherstash/auth` / `vitest` / `typescript` from
  `catalog:repo`. It had its own `package-lock.json` and an `npm ci` until
  CIP-3744; the pin that mattered was `@cipherstash/eql 3.0.2`, the last place in
  the tree where the SQL that STORES a payload could disagree with the Rust that
  EMITS it — and it would have disagreed in a database, not in CI.

  The cost of membership: root `pnpm test` is `turbo test --filter
  './languages/typescript/packages/**' --filter './packages/**'`, which now
  reaches this package. It is kept out by **naming no
  live script after a turbo task** — the suite's runners are `vitest:live` and
  `vitest:live:coverage`, which `turbo.json` knows nothing about. `test` is the
  obvious trap and `test:integration` is the less obvious one (a real turbo task,
  invoked by four integration workflows — all `--filter`ed today, so an
  unfiltered `turbo run test:integration` is what would bite).
  `src/integrationSuiteCi.test.ts` derives the forbidden set from `turbo.json`
  rather than listing it, so a task added there tomorrow is covered.

  `typecheck` is the deliberate exception: it *should* run under `turbo run
  typecheck`, and does, from `tests.yml`, on every PR that can reach the JS
  side (see "`tests.yml` gates its live jobs" below). It needs no credentials
  and no database, and its tsconfig sets `checkJs` so the suite's two `.cjs`
  fixtures are compiled too — one of them is a real `AccessKeyStrategy` call
  site, and a `tests/**/*.ts` scope would leave it checked by nothing but the
  path-filtered credentialed job.
- **Run it locally** from `languages/typescript/packages/protect-ffi`:

  ```bash
  mise run setup                 # pnpm install, docker compose up, EQL v2 + v3
  mise run test:integration:all  # includes tests/lock-context.test.ts
  ```

  `mise run test:integration` is the same suite **minus** lock context — prefer
  `:all`, which is what CI runs. Both tasks live in
  `integration-tests/tasks.toml`, included from `mise.toml`'s `[task_config]`,
  and both build the binding themselves (debug) before invoking vitest. Postgres
  is on **5436** (`docker-compose.yml` publishes `5436:5432`); `mise.toml`'s
  `[env]` carries the matching `PG*` values, and mise's `[env]` overrides an
  inherited one, so a stale `PGPORT` in your shell cannot misroute the tests.
- **In CI it runs from `.github/workflows/integration-protect-ffi.yml`** —
  path-filtered to this package (and the two actions it uses), credentialed, and
  fork-PR-skipped like the other `integration-*.yml` jobs. Two things there are
  deliberately *not* copies of upstream: it builds the binding with
  `.github/actions/build-ffi-binding` (`wasm: 'true'`) rather than
  `mise run build:debug`, because a **release** `index.node` at the package root
  satisfies `src/load.cts`'s `debug:` fallback and that action caches it; and it
  invokes vitest directly, since the mise task would recompile in the debug
  profile over the artifact the rest of CI already paid for. It does **not** use
  `.github/actions/integration-db` — the EQL installs in `tasks.toml` pipe SQL
  through `docker exec -i protect-ffi-postgres`, which only this suite's own
  compose file produces, and that action provides no EQL at all.
- **Nothing else in the repo installs EQL v2.** `eql:download` pulls the
  `eql-2.2.1` release bundle from GitHub and `eql:install` applies it;
  `tests/postgres.test.ts` needs it (`eql_v2_encrypted`,
  `eql_v2.add_encrypted_constraint`) while `tests/postgres-v3.test.ts` needs the
  `eql_v3_*` domains. Skip either and half the suite fails on missing SQL
  functions.
- **`eql:v3:install` builds `@cipherstash/eql` first, and has to.** The task
  reads the bundle through `@cipherstash/eql/sql`, which the package's `exports`
  map resolves to `dist/sql.js` — a tsup output. That was free while `npm ci`
  unpacked a published tarball with `dist/` already in it; from the workspace it
  is a build. Without it the task dies on `ERR_MODULE_NOT_FOUND`, which reads as
  a broken dependency rather than an unbuilt one.
- **`src/integrationSuiteCi.test.ts` asserts a root workflow still runs it.**
  The suite ran on every upstream PR and then ran *nowhere* for the whole
  absorption, because the workflow that drove it was deposited under
  `languages/typescript/packages/protect-ffi/.github/` — a directory GitHub never reads. That test is
  what stops it going quiet again, and it deliberately scans only the repo-root
  workflow directory.

## Working on EQL

`packages/eql` is a subtree import, not a package directory, and almost
everything surprising about it follows from that. Its own `AGENTS.md`
(`packages/eql/AGENTS.md`) covers EQL-internal work — SQL authoring, the codegen
pipeline, documentation standards. The notes below cover the *seams* with this
monorepo, which is where the silent failures are.

- **The package is at `packages/eql/packages/eql`, two levels down.** The
  subtree root has no `package.json` by design, so a tool that globs one level
  under `packages/` selects the root — a directory with no manifest and no
  scripts — and not the package. It is also outside `languages/typescript/`,
  where every other npm package lives. That is why root `pnpm test` is
  `turbo test --filter './languages/typescript/packages/**' --filter
  './packages/**'`: under a one-level `./packages/*` filter the task graph
  contained `@cipherstash/eql#build` (pulled in transitively by its consumers)
  and **no `#test` at all**, so its Vitest suite ran nowhere while CI stayed
  green, and a filter naming only `languages/typescript/` drops it the same
  way. `build` can stay one-level because consumers pull it through `^build`.
  Anything else that walks the package roots needs the same treatment —
  `scripts/lint-typecheck-scope.mjs` already carries the nested roots
  explicitly.
- **Anything invoking a mise task must run with `working_directory:
  packages/eql`.** `packages/eql/mise.toml` is ~900 lines and its
  `[task_config].includes` pulls in `tasks/`, `tasks/postgres.toml` and
  `tasks/fixtures.toml`; task bodies address `tasks/…`, `release/…` and
  `tests/sqlx/…` relative to the subtree root. mise reads config from the
  current directory and its parents, so invoking from the repo root finds no EQL
  config and fails with a *trust* error that reads like a broken toolchain
  rather than a wrong directory. `[env]` also pins `EQL_ROOT = {{config_root}}`,
  because two task scripts use `git rev-parse --show-toplevel`, which after the
  import returns the **monorepo** root — and one of them,
  `tasks/test/doc-anchors.sh`, fails silently when that is wrong.
- **`packages/eql/.github/` is gone, and a test fails if it returns.** It was a
  dead deposit: GitHub reads workflows from the repo root and nowhere else, so
  the eleven files that arrived with the subtree ran on nothing.
  `scripts/__tests__/eql-suite-ci.test.mjs` held them as a shrinking allowlist
  until the release port emptied it, and now asserts the directory is gone.
  **Never put a workflow under a package.** That same test also asserts that the three SQLx suite tasks are
  invoked by name from a root workflow, that every `dorny/paths-filter` path is
  scoped to `packages/eql/`, and that every mise task shelling out to cargo is
  either reachable from a root workflow or exempted with a written reason.
  That scan now follows a task's `tasks/*.sh` delegations **transitively**
  (cycle-guarded, and it throws rather than truncating past
  `MAX_SCRIPT_DEPTH`), and it reads the `run:` bodies of composite actions a
  workflow reaches through `uses: ./…`. Both used to stop at one hop, and both
  failure directions were live: a cargo helper reached only at depth 2 dropped
  out of `CARGO_TASKS` entirely — no orphan reported, no exemption demanded,
  and the job running it stopped counting as a Rust job for the cache check —
  while a mise task invoked from a composite action read as run by nobody,
  whose natural repair is an exemption claiming CI does not run it.
- **The EQL release pipeline is built and ARMED, and the switch that armed it
  is derived rather than flipped.** Five artefacts ship at one version — the npm
  package, the `eql-bindings` crate, the SQL bundle, the docs bundle and the
  `postgres-eql` image — and the workflows that produce them all live at the
  repo root now:

  | file | what it does |
  |---|---|
  | `release.yml` | `classify` + the EQL production and prerelease jobs. It is one file with the JS and FFI releases because npm trusted publishing binds a package to a repository **and a workflow filename** |
  | `_build-eql-sql.yml`, `_build-eql-docs.yml` | `workflow_call` reusables, called from both EQL paths so there is one build path per artefact |
  | `release-plz.yml` | the crate. **Its filename cannot change** — crates.io Trusted Publishing binds to it |
  | `release-postgres-eql-image.yml` | the GHCR image, dispatched by `release.yml` on production finals |
  | `lint-release.yml` | merged into the root file of the same name |
  | ~~`rebuild-docs.yml`~~ | **not ported.** It targeted the retired docs site through the deprecated `DOCS_WEBHOOK_URL`; versioned docs artifacts are still built by `_build-eql-docs.yml` |

  **The SQL, docs and image jobs key on the registry and the tags, not on the
  run that published.** `release.yml`'s `eql-assets` job runs
  `scripts/eql-release-assets.mjs`, which reports the assets as owed when npm
  carries the tree's EQL version and the `eql-<version>` tag does not exist,
  and builds them at the commit the `@cipherstash/eql@<version>` tag names. So
  a run whose `changeset publish` failed still builds them, and a later push
  repairs a release that never got them — EQL 3.0.6 was the first. The four
  jobs are `!cancelled() && …` because the implicit `success()` is false when
  any job up the `needs:` chain was skipped, and `publish-ffi` and
  `publish-auth` are skipped on most releases.

  **Inertness is a derived switch, not a flag somebody flips.** The one piece
  of state is `FROZEN_PUBLISHERS` in `scripts/release-gate.mjs` — the existing
  map recording "this package lives here but is published elsewhere" — and
  every job that publishes an EQL artefact is gated on its answer. **The
  Phase-5 cutover armed the pipeline by deleting EQL from that map**, with no
  second thing to remember, because the cutover had to delete it anyway: the
  release gate blocks every release of a frozen package. A separate flag would
  have failed silently in the worst direction — an npm package published with
  no SQL release, no docs and no crate. `eql-pipeline-armed.test.mjs` now pins
  the armed state, so re-freezing EQL is a deliberate edit, not a side effect.

  **Two readers, one map, and they are not the same code path.** Say which you
  mean:

  - `scripts/eql-pipeline-armed.mjs` imports the map and answers "may this
    repository publish EQL at all?". Ten jobs across `release.yml`,
    `release-plz.yml` and `release-postgres-eql-image.yml` carry
    `if: needs.eql-armed.outputs.armed == 'true'`. That covers the SQL bundle,
    the docs, the crate, the image and the *prerelease* npm publish.
  - The **production npm publish does not.** `release.yml`'s `release` job runs
    `changeset publish` gated only on `needs.gate.result == 'success'`, and
    `.changeset/config.json` has `"ignore": []`, so `@cipherstash/eql` is
    publishable like any other workspace member. What held it while it was
    frozen was `release-gate.mjs` exiting non-zero for a frozen publisher,
    which fails the `gate` job and skips `release` entirely.

  Both keyed on the same map, so the one deletion armed all five. But
  nothing asserts the two agree: relax the gate and the npm half opens while
  `eql-armed` still reports `false` and the other four jobs skip correctly —
  which is exactly the outcome the derived switch exists to prevent. This
  paragraph said "every one sits behind `eql-pipeline-armed.mjs`" until an
  audit read the `needs:` list. Run `node scripts/release-gate.mjs` for what
  the gate is doing right now rather than inferring it from here.

  **The cutover needs two more things, neither of which a workflow can assert
  ahead of time:** a `GPG_PRIVATE_KEY` secret (release-plz signs its commit and
  tag, and this repository has none); write access from here to the
  `ghcr.io/cipherstash/postgres-eql` package, still linked to
  `cipherstash/encrypt-query-language`. The old docs-site webhook is not a
  cutover dependency: that site and `DOCS_WEBHOOK_URL` are retired.
- **A release workflow may not restore a cache, including a Rust one.**
  `lint-no-workflow-caching.mjs` forbids a cache restore anywhere an artefact is
  published; `eql-suite-ci.test.mjs` wants `Swatinem/rust-cache` on every job
  that compiles Rust. Four EQL release jobs do both, so they pay a cold compile.
  The exemption is derived from the linter's own target list rather than copied,
  so the two cannot disagree about which jobs those are.
- **The EQL path filters are three copies of one list, and the list is derived
  now, not remembered.** `test-eql.yml` writes it twice (an `on: push: paths:`
  filter deciding whether the workflow starts at all, and a
  `dorny/paths-filter` `relevant:` block gating the heavy jobs inside a pull
  request); `bench-eql.yml` writes a third copy. GitHub has no YAML anchors, so
  nothing but `scripts/__tests__/eql-workflow-filters.test.mjs` keeps them
  together. That file now also walks each `mise run` in both workflows out to
  the task it names — through `[tasks."…"]` tables, file tasks under `tasks/`,
  `depends`, and nested `mise run` calls — and fails if the `push` filter does
  not select a path those task bodies name. That is what found
  `packages/eql/docs/**`, `packages/eql/docker/**`, `packages/eql/README.md`
  and `packages/eql/SUPABASE.md` missing from all three copies while
  `docs-static`'s `mise run test:docs_v3_grep` scanned every one of them: a
  push to main touching only documentation started no EQL workflow at all.
  **`pull_request` was never affected** — it applies no `paths:` filter, and
  `docs-static` and `doc-anchors` are deliberately not relevance-gated. The
  derivation reads paths that are WRITTEN DOWN; it cannot see `postgres:up`
  picking up `tests/docker-compose.yml` from its working directory, or the glob
  pathspec in `tasks/test/doc-anchors.sh` (`git ls-files '*.md'`, i.e. every
  tracked markdown file in the subtree). Those are still read by hand.
- **One version, five artefacts.** `@cipherstash/eql` (npm), the `eql-bindings`
  crate, the SQL bundle, the docs and the `postgres-eql` image all ship at a
  single version V. The npm package's `version` is the source of truth
  (`changeset version` owns it) and `scripts/sync-lockstep-versions.mjs`
  propagates it to the crate and, via `mise run
  release:prepare_bindings_assets`, to the stamped SQL and release manifests. It
  runs from the root `version` script — Changesets only invokes the *root* one,
  which is why the script lives at the repo root and derives the subtree path
  itself. **`mise run build --version X` does not treat `--version` as a
  cache-key input**: it is absent from `tasks/build.sh`'s `#MISE sources`, so on
  unchanged SQL and Rust it is a cache hit that re-serves whatever version the
  previous build stamped. `tasks/release/prepare-bindings-assets.sh` passes
  `--force` for exactly that reason and then greps the stamp back out of the
  SQL before writing a manifest over it — read its comment before touching that
  path. Without both, the bundle ships stamped one version under a manifest,
  crate and npm package claiming another, and every digest still verifies.
  `scripts/__tests__/eql-sql-asset-freshness.test.mjs` is what holds the
  result. It compares the npm package's `version` against every
  `release-manifest.json` under the subtree, against
  `src/generated/release-manifest.ts`, against the `eql-bindings` crate
  manifest, and — the one the cache hit actually breaks — against the `COMMENT
  ON SCHEMA eql_v3 IS '…'` stamp inside the install bundle itself. All of those
  are needed: the digests are recomputed over whatever bytes were served, so a
  stale bundle verifies perfectly; only the stamp records which build produced
  it. The predicate lives in `scripts/sync-lockstep-versions.mjs`
  (`eqlLockstepSkew`) because the release hook needs the same answer, and a
  PR-time guard that could disagree with the release-time decision is two
  guards. **It is deliberately not keyed to `FROZEN_PUBLISHERS`.** The gate's
  `FROZEN_ARTEFACT_DIGESTS` check compares the tree against *npm* and lost
  its EQL entry at the Phase-5 cutover; this compares the tree against *itself*,
  which is a property of a lockstep release rather than of who publishes it, so
  it survives.
- **The version hook no longer rewrites the SQL assets on a release that does
  not bump EQL.** `scripts/sync-lockstep-versions.mjs` runs on *every* release,
  and its step 4 (`mise run release:prepare_bindings_assets`) re-hashed freshly
  built SQL and overwrote all four release manifests plus both copies of the
  bundle — unconditionally, including when the version had not moved.
  `packages/eql/mise.toml` pins `rust = { version = "latest" }`, so the
  toolchain compiling `eql-codegen` is not the same one month to month, and
  nothing anywhere proves that regenerating from in-tree source reproduces
  npm's published bytes. Put those together and a release that never touched
  EQL can pick up a new digest under an unchanged version, at which point the
  next `release-gate.mjs` run fires `frozen-bytes-skew`, the `gate` job exits
  non-zero and `release` is skipped — the whole release blocked by an artefact
  nobody was releasing, *after* `changeset version` has already rewritten every
  manifest and CHANGELOG in the tree.
  Step 4 now runs only when `eqlLockstepSkew` finds a disagreement, and
  re-checks afterwards that the copy actually landed in both directories. A
  real bump always disagrees (`package.json` moves first), so the skip is not
  reachable by bumping. What it declines is the no-op — and for in-tree SQL
  *source* changed without a changeset, declining is the correct answer rather
  than a missed one: regenerating there republishes different bytes under a
  released number, which is precisely what the gate refuses. The changeset is
  what brings the rebuild back.
  **Pinning `rust` in `packages/eql/mise.toml` was considered and rejected**:
  it is a one-line divergence in the ~900-line file upstream edits most, it
  changes what the whole EQL CI surface compiles against, and with the skip in
  place the release-stopper is closed without it. If wanted, the pin belongs
  upstream and arrives by subtree pull.
- **`eql-bindings`' `stack-encrypt` feature names a stack-encrypt VERSION, and
  the published crate is built against that version, not the tree.** The
  dependency is `path` + `version`: the path is what every in-tree job
  compiles, the version is what crates.io resolves once `cargo publish` strips
  the path. The two agree only if the stack-encrypt on crates.io at that
  version has the API `src/encryption.rs` uses — and nothing in a path build
  can tell. stack-encrypt 0.1.0 shipped without `Describe`, and the feature
  would have published against it while every test passed. Two guards compile
  the feature FROM THE PACKAGED CRATE against the registry: `cargo publish
  --dry-run --all-features` in `test-eql.yml`'s `rust-crates` job, and
  `publish_all_features = true` in `packages/eql/release-plz.toml`. Without
  `--all-features` both verify the default feature set, which is the feature
  off. Consequences: the stack-encrypt a bump of that requirement names must
  reach crates.io before eql-bindings does (the root release-plz line is
  publish-only — a stack-* version moves by a hand-edited `Cargo.toml`, and
  cargo refuses a requirement the in-tree path dependency does not satisfy, so
  the bump lands in the stack-encrypt PR first); on a PR that names a
  stack-encrypt not yet on crates.io the dry-run step cannot build against
  the registry and says so as a WARNING rather than failing, because that PR
  merges before the crate can ship and the case is already loud at publish —
  only a version that resolves and then does not compile fails the step; and
  `release-plz.yml`'s `release` job runs after `release-crates` so that on a
  push releasing both, the crate eql-bindings resolves exists by the time it
  looks.
- **`eql-bindings` resolves by path from `languages/typescript/packages/protect-ffi`, never from
  crates.io**, and `scripts/lint-no-eql-registry-pins.mjs` (`pnpm run
  lint:eql-pins`) is what keeps it that way. The two halves of EQL are the Rust
  that EMITS a payload and the SQL that STORES and queries one; a registry pin
  lets them drift apart silently — it compiles, it passes CI, and it fails in a
  database. The linter reads every `Cargo.toml` and `package.json` plus
  `pnpm-workspace.yaml` (pnpm resolves `overrides` and `catalogs` from there,
  and a top-level npm-format `overrides` block in a `package.json` is silently
  ignored, so it is the one place a workspace-wide pin can be written and take
  effect). It exits **2**, not 0, when its own configuration has gone stale —
  a source it could not read, a declaration it expected and no longer sees, or
  an exemption excusing nothing. There are **no exemptions today**: the only one
  there had ever been (`languages/typescript/packages/protect-ffi/integration-tests`, which installed
  with `npm ci` and could not take a `workspace:` specifier) was retired when
  that directory joined the pnpm workspace, and the guard's own staleness rule —
  keyed on "excuses nothing", not "names nothing" — is what forced it out in the
  same commit rather than leaving a standing permission behind. Adding one means
  writing the reason down.
  It also reads the Cargo redirect tables — `[patch.*]` (including
  `[patch."https://…"]` and the dotted `[patch.crates-io.eql-bindings]` form)
  and `[replace]` — plus **`.cargo/config.toml`**, because cargo honours a
  `[patch]` written there and a walk keyed on manifest filenames never opens
  it. That is the `pnpm-workspace.yaml` failure one ecosystem along: the
  quietest place to re-point a dependency is the file the linter was not
  reading. Still not read: `[source.*] replace-with`, which redirects the whole
  registry rather than naming a crate, so there is no `eql-bindings`
  declaration to classify — closing it is a different check (does this tree
  redirect crates.io at all), not an extension of this one.
  **`packages/eql`'s own cargo tasks still pass no `--locked`.** `mise run
  test:crates`, `codegen:parity` and the SQLx archive/partition tasks all shell
  to a plain `cargo …`. `cargo tree --locked` exits 0 there today, so the flag
  would pass if added — and this is the workspace whose `Cargo.lock` the
  lockstep bump actually moves. Left open only because it means editing the
  subtree's `mise.toml`.
- **SteVec selectors in the SQLx suite are read from the fixtures, never
  pinned.** A selector is a MAC over (column context, JSONPath) under the
  *workspace keyset*, so the same path has a different selector in every
  CipherStash workspace. Two pinned constants broke the whole suite each time
  CI's `CS_WORKSPACE_CRN` changed (#1200). Tests now call
  `fixtures::v3_doc_integer::field_op_selector` and
  `fixtures::v3_ste_vec::hello_op_selector`, which apply a written rule to the
  loaded fixture and fail, listing every candidate, when zero or several
  selectors match. The jsonb_entry matrix resolves the selector at runtime and
  queries the literal `payload -> '<sel>'::text` customers write.
  `tests/sqlx/tests/selector_literal_guard.rs` fails on a random-looking
  standalone 32-hex run, in any case, in any `.rs` file under the crate's `src/`
  and `tests/`, SQL and escaped JSON inside Rust strings included, and counts a
  string escape (`\n`, `\x`), a `0x` prefix or an integer suffix (`0x…u128`)
  as a boundary. It does not catch a selector split into pieces, such as a
  `[u8; 16]` array of `0x..` bytes; the generated
  `fixtures/*.sql` files hold real selectors and are not scanned. It runs
  DB-free in `mise run test:schema` so fork PRs get it too; a forged selector
  must be visibly fake (`"00000000000000000000000000000001"`). The suite passes
  against any workspace. That a keyset and path still produce the same selector
  bytes is pinned separately, in the encryption test crate
  (`packages/eql/tests/encryption/tests/ste_vec_selectors.rs`, regenerated only
  with `EQL_UPDATE_STE_VEC_SELECTORS=1`, exactly `1`). It pins the index config
  production really sends for an EQL v3 JSON column, the unrewritten
  `prefix: "enabled"` sentinel included (#1203: a fix there changes every stored
  v3 JSON selector and is meant to fail the pin). It also records the fake index
  key it derives under: a changed key fails first, with a message naming it a
  stack-kms test-infrastructure change rather than a stored-data break. It pins
  the cipherstash-client and cipherstash-config (the crates that compute the
  selectors) the EQL workspace resolves; protect-ffi resolves its own from its
  own lockfile, and `scripts/__tests__/cipherstash-client-parity.test.mjs`
  (`pnpm run test:scripts`, every PR) fails when the two lockfiles disagree on
  the version, source or checksum of either, so a protect-ffi bump has to move the EQL pins with it. Primitive
  dependencies such as blake3 are not compared, and already differ at patch
  level.
- **`FROZEN_PUBLISHERS` is what stops this repo publishing a package whose
  publisher lives elsewhere, and it is a mechanism, not a status.** `scripts/release-gate.mjs` carries a map of every
  package that lives here but is published from another repository. For each,
  the gate **exits non-zero** — failing the `gate` job, which skips `release`
  entirely — on any of three conditions:

  1. the package's committed version is missing from npm;
  2. any published package carries a runtime `workspace:` range that only that
     package could satisfy;
  3. the frozen package's in-tree artefact is **not the bytes published under
     the version the tree claims**.

  Any one stops the Version Packages PR and the publish alike. A changeset-side
  guard sees none of them.

  **Whether the gate is blocking anything right now is a question for the
  registry, not for this file: run `node scripts/release-gate.mjs` and read what
  it says.** `tests.yml` runs the same script at PR time so the answer arrives a
  merge earlier. Which registry publishes what, and whether trusted publishing
  has been repointed, is likewise configuration — check the registry, do not
  read it here. This bullet used to narrate that state and was wrong twice.

  **The map is empty, and empty is a legitimate state.** EQL left it in its
  Phase-5 cutover, and the `@cipherstash/auth` packages in the arming PR of
  the stack-* crates import. A package absorbed before its publisher moves
  goes back in, with its artefact in `FROZEN_ARTEFACT_DIGESTS`, and both
  entries are deleted in the PR that repoints its publisher — not afterwards.
  `scripts/__tests__/frozen-publisher-docs.test.mjs` holds this file and
  `SECURITY.md`'s "Note on publishing" to the map — the last being
  the one file that tells a reporter which pipeline built the artefact they
  are reporting on. `release-gate.test.mjs` asserts the map carries no EQL,
  auth or FFI name: the seven protect-ffi packages were left in it after
  their own cutover, which armed the gate against the first release that
  cutover had just enabled. With nothing frozen, the tests drive the mechanism
  with EQL's old entry as an injected fixture.

  The seven `@cipherstash/auth*` packages were frozen the same way from the
  stack-* crates import until its arming PR, which moved npm trusted
  publishing here and deleted them from both maps. That also armed
  `release.yml`'s `auth-artifacts` and `publish-auth`, which run when the gate
  reports `auth=true`, and `release-plz.yml`'s `release-crates` for
  `stack-auth` and `stack-profile`, whose switch is
  `node scripts/eql-pipeline-armed.mjs crates`. Re-freezing `@cipherstash/auth`
  stops both lines. The gate's `files` and `noTreeBytes` entry shapes date from
  that freeze and have no entry today. `biome.json` still excludes the 19
  tracked files the wrapper publishes, so a reformat does not ride along with
  an auth release.

  **A minor of `@cipherstash/auth` needs `scripts/with-lockstep-peers-hidden.mjs`
  to come out as a minor.** The wrapper pins its six platform packages as
  exact-version optional `peerDependencies` (`workspace:*`). They are peers
  and not `optionalDependencies` on purpose: Deno's resolver, and Supabase
  Edge Runtime with it, treats a missing optional platform package as a fatal
  graph error. Changesets gives a dependent a MAJOR bump when a peer leaves
  its range on a minor, and reads `workspace:*` as "exactly the current
  version", so a `minor` changeset planned 0.44.1 -> 1.0.0 for all seven
  packages with no changeset asking for a major. A patch is exempt from that
  rule, which is how 0.44.1 went out unnoticed. Inside a fixed group the rule
  is a false positive, because the range and the version move together, so
  the root `version` script runs `changeset version` through that wrapper: it
  takes a fixed group's own `workspace:` peers out of the manifest while
  Changesets plans, and puts them back. The committed and published manifests
  are unchanged. `scripts/__tests__/with-lockstep-peers-hidden.test.mjs`
  drives the real CLI both ways. `changeset status`, and so anything that
  reads its plan, is NOT wrapped and still reports the major; the Version
  Packages PR is what shows the real number, so read the auth version there
  before merging it.

  **Check 3 is the one worth understanding before you touch a frozen package.**
  For a package this repo publishes, in-tree bytes differing from npm is an
  unreleased change — every pull request. For a frozen one it is a
  contradiction: the version cannot be released from here, so the tree is not
  proposing those bytes, it is *asserting they are already on npm under that
  number*. Nothing local can notice when that stops being true, because
  `sql/release-manifest.json` is regenerated with the SQL and goes on agreeing
  with it; only the registry disagrees. That has happened, and the SQL would
  have reached a customer database through `stash eql install`, carrying
  functions the version it reports does not define.

  The CLI now refuses a bundle whose bytes do not hash to its own release
  manifest (`languages/typescript/packages/cli/src/installer/bundle-digest.ts`), but that catches a
  corrupt or tampered `node_modules`, **not** this — a frozen-package skew
  regenerates the manifest alongside the SQL, so the two agree locally. The
  release gate is still the only thing that notices. It `npm pack`s the frozen
  package and compares the two release manifests; `FROZEN_ARTEFACT_DIGESTS`
  says which artefact, keyed identically to `FROZEN_PUBLISHERS` and deleted
  with it.

  That `npm pack` path was itself executed by **no test** until the #915
  follow-up: every unit test injected both digests and the process test shimmed
  `npm` to answer `npm view` only. Driving it for real found two defects —
  `--silent` suppressed the error text the function classified on, and npm
  answers a missing *version* of an existing package with `ETARGET`, not
  `E404`, so the exact case the function documents became an uncaught throw
  that swallowed the actionable remedy. Assume a guard is untested until you
  have watched it fail.

  Note also that `@cipherstash/eql@3.0.5` did not come from `changeset
  version`: eleven unrelated changesets were pending, so the bump was entered
  by hand in `packages/eql/packages/eql/CHANGELOG.md`. Read that CHANGELOG
  entry before assuming a version's provenance.
- **Changesets for `@cipherstash/eql` go in the repo-root `.changeset/`.** The
  subtree's own `.changeset/` was deleted with the import; there is no second
  one to put them in by mistake.
- **The JSON tree family is EQL v4 only and spans two crates.** The engine
  half is `packages/stack-encrypt/src/index/json/` (the `Json` index, `JsonDocument`,
  the query terms); the SQL is `packages/eql/src/v3/json_tree/` under
  `-- ONLY EQL VERSION: 4`; the EQL types are hand-written in
  `packages/eql/crates/eql-bindings/src/v4/json_tree.rs`; and the live
  oracle, containment over the encrypted column against PostgreSQL's own
  `jsonb @>` over the plaintexts, is `packages/eql/tests/encryption/tests/json_tree.rs`,
  run by `mise run test:encryption:postgres`. The design and its
  implementation notes are `docs/plans/2026-10-17-json-tree-index.md`.
  Tests that read a stored document without PostgreSQL use
  `stack_encrypt::eql_simulator`, Rust copies of the EQL read functions
  (`json_tree_children`, `json_tree_subtree`). Production code never calls
  them. The functions are behind the `eql-simulator` feature.
  stack-encrypt's own tests turn it on with a dev-dependency on the crate
  itself. The EQL encryption test crate turns it on in its `Cargo.toml`. A
  change to how a read finds or walks entries changes the SQL and the
  simulator together.
  In v4 it carries v3's names for the searchable JSON document: the target
  `JsonSearch` stores `public.eql_v4_json_search`, queried with
  `eql_v4.query_json` and `eql_v4.query_json_leaf`, with entries
  `public.eql_v4_json_entry`; `json_tree` names the implementation only (the
  SQL directory, the Rust structs, the SQL functions). The v3 SteVec SQL
  that owns those names in v3 (`src/v3/json/` and the generated
  `json_entry_<T>` cross files) is `-- ONLY EQL VERSION: 3`, so no bundle
  carries both.
  A change to the derivations on one side (a PAE domain, the header layout,
  the projection shape) is a change to the other: the Postgres suite is
  what holds them together.

## Working on the Rust crates

The stack-* crates came from `cipherstash/cipherstash-suite`, which still owns
`cipherstash-client`, `cts-common`, `zerokms-protocol` and `zerokms-keyset`
(published as `recipher` up to 0.3.3). Here those come from crates.io, and
`Cargo.lock` holds their exact versions. In the root `Cargo.toml`,
`zerokms-keyset` is pinned with `=`, and so are the order
schemes `clww-ore` (formerly `cllw-ore`) and `ore-rs`, which live in
`cipherstash/ore.rs`: a new release of either can change every stored order
term. `cts-common` and `zerokms-protocol` take caret
requirements, because the published `stack-auth` inherits them, and an
exact pin would stop the suite sharing one `cts-common` with it.

The AEAD crates (`recipher-aead`, `recipher-frame`, `recipher-derive`) and
`recipher-normalize` live here, in `packages/`. They moved from
`cipherstash/vitaminc`, where they had other names:

- `recipher-aead`: old name `vitaminc-aead`;
- `recipher-frame`: old name `vitaminc-aead-frame`;
- `recipher-derive`: old name `vitaminc-aead-derive`;
- `recipher-normalize`: old name `vitaminc-normalize`.

Their owner publishes them by hand; release-plz does not. The AES-256-GCM
leaf cipher is in `stack-encrypt` (`cipher::aes`), so nothing here uses
`vitaminc-encrypt` 0.10.

`vitaminc-prf` and `vitaminc-ore` moved here from `cipherstash/vitaminc`
too. They keep their names, and are not published from here yet. They
depend on `vitaminc-aead` 0.10 and `vitaminc-normalize` 0.10, the old
names, by path. Those paths are the thin crates in `packages/vitaminc-aead`
and `packages/vitaminc-normalize`. Each thin crate only re-exports a
renamed crate.

The other vitaminc crates come from crates.io at 0.10. Some of them depend
on crates here. The `vitaminc` umbrella crate depends on
`vitaminc-aead`, an old name, and `vitaminc-hmac` on `vitaminc-prf`.
`clww-ore` and `ore-rs` depend on `vitaminc-ore`, and `ore-rs` on
`vitaminc-prf` too. Stack Encrypt passes
them the renamed crates' types, so they must build against the same code.

So every Cargo workspace that resolves any of these crates at 0.10 has a
`[patch.crates-io]` table. Its relative paths point `vitaminc-prf` and
`vitaminc-ore` at the copies here, and the old names at the thin crates.

A workspace must have exactly one of each at 0.10: the path crate. Check
with `cargo tree -i vitaminc-aead@0.10.0`, and the same for the old name
`vitaminc-normalize` (a thin crate), `vitaminc-prf` and `vitaminc-ore`. A
new workspace that resolves any of them needs the same table.

The patch covers the 0.10 line only, so the `vitaminc-aead` 0.5.1 that
`cts-common` reaches through `vitaminc` 0.5.1 still comes from crates.io.
Nothing depends on `vitaminc-aead-derive` 0.10 any more, so no table
patches it. A thin crate's version stays 0.10.0, so that the 0.10
requirements of the crates.io crates match it. A change to `vitaminc-prf`
or `vitaminc-ore` must keep its version on 0.10 until it is published from
here.

`cargo publish` drops `[patch]` tables. So a packaged `stack-encrypt`
takes `vitaminc-prf` and `vitaminc-ore` from crates.io, and they build
against crates.io's `vitaminc-aead` 0.10.x and `vitaminc-normalize` 0.10.x
(the old names). Their types are not the renamed crates' types, so it
cannot compile until those crates are released against the new names. So
`tests-crates.yml` does not package `stack-encrypt`, and says so in a
warning. It packages the four renamed crates together in a step of its
own.

- **Three Cargo workspaces, not one.** The root workspace, protect-ffi's and
  EQL's. The root has the seven stack-* crates, the three AEAD crates,
  `recipher-normalize`, `vitaminc-prf`, `vitaminc-ore`, the two thin crates
  and the three node binding crates. The root `Cargo.toml` excludes the
  other two. EQL's patches the vitaminc crates to the copies and thin crates
  here, as the root does. protect-ffi's resolves no `vitaminc-aead` 0.10
  (the old name of `recipher-aead`). The
  TypeScript SDK's crates (`languages/typescript/packages/recipher-js`, napi-rs 3:
  the addon `crate` and the value bridge `value-napi`) are a detached workspace
  too, with its own `Cargo.lock`, depending on stack-encrypt by path. The value
  bridge's test addon (`value-napi/tests/addon`) is one more, built by that
  crate's own `tests/node.rs`. The
  three fuzz crates, the two Go guests and the EQL v4 block ORE timing
  harness's ciphertext generator
  (`packages/eql/tests/timing/ore_block_v2/ctgen`) are detached workspaces
  too, each with its own `Cargo.lock`. None of them has a Dependabot entry.
  CI builds the generator nowhere, so `test-eql.yml` checks its lock with
  `cargo metadata --locked`, and `run.sh` builds it with `--locked`.
- **The toolchain is pinned in the root `mise.toml`:** Rust 1.94.1 (the
  `stack-encrypt` `tests/ui` trybuild snapshots record its diagnostics) and
  Go 1.26.10, the module's `go` minimum (#1300: the first 1.26 patch whose
  `crypto/x509` blocks the compromised eMudhra intermediates). EQL's
  `mise.toml` overrides the Rust pin in its folder.
  protect-ffi's does not pin Rust, so the root pin applies there.
- **The cargo tools are pinned in `mise.test.toml`, not `mise.toml`:**
  nextest, llvm-cov, crap, mutants, fuzz, udeps, deny and vet. EQL and protect-ffi
  inherit the root `mise.toml`, so a cargo tool there would be built in their
  jobs too. Reach them with `mise x --env test -- …`, as the tasks do; CI jobs
  that use them set `MISE_ENV: test`.
- **Run the tests with nextest, under the test env:** `mise x --env test --
  cargo nextest run --workspace --all-features`. Doc examples are `mise run
  test:doc`; rustdoc with warnings as errors is `mise run doc`. Plain `cargo
  test` over the workspace is not equivalent: it runs a binary's tests as
  threads of one process, and the `stack-kms` builder tests that set
  environment variables race there.
- **The node bindings keep cargo off `pnpm test`.** Their `test` runs vitest
  and Biome against a binding already built with `pnpm --filter
  @cipherstash/auth --filter @cipherstash/profile run build:debug`;
  `test:cargo` runs the crate's tests. Both builds write napi's generated
  typings to the committed `native.d.ts`; `index.d.ts` is hand-written. After
  a `#[napi]` change, rebuild and commit `native.d.ts`, or CI's drift guard
  fails.
- **CI:** `tests-crates.yml` (fmt, clippy, nextest including the trybuild
  `tests/ui` binary, doctests, rustdoc, the node bindings and
  `stack-auth-wasm`), `tests-golang.yml` (WASI checks, the guests, the Go
  module on Linux, macOS and Windows (macOS only, for now, on a pull request
  into any branch but `main`: #2017. A pull request moved onto `main` needs a
  new push before Windows runs), its PostgreSQL tests against the EQL v4
  bundle built from the tree — `mise run go:test:postgres` locally, which also
  runs the Rust and Go EQL/JSON conformance lane and so needs `psql` and the
  `MISE_ENV=test` cargo tools — and the live tests), `crap-crates.yml`,
  `mutants.yml`, `fuzz.yml`, `miri.yml`, `udeps.yml`, and for the three
  AEAD crates `kani.yml`, `supply-chain-recipher-aead.yml` and
  `storage-corpus.yml`.
  `scripts/__tests__/crates-ci.test.mjs` fails when a mise task in the root
  `mise.toml` or the crate `tasks.toml` files it includes loses its last CI caller.
- **Auth refresh cancellation soak:** `tests-auth-refresh.yml` runs a short,
  seeded, virtual-time soak on every PR and the long run on auth changes and
  Version Packages PRs. `release-plz.yml` also requires the long run before
  `release-crates` can publish. Run it locally with `mise run
  test:soak:stack-auth`; it needs no credentials or live services.

### Fuzzing

Untrusted-input parsers are fuzzed with cargo-fuzz / libFuzzer. The fuzz
crates live in `packages/*/fuzz/` (detached workspaces) and run via `fuzz:*`
mise tasks. The tasks run on the Rust that the root `mise.toml` pins, with
`--sanitizer none`, so they need no nightly toolchain. For example:

```bash
mise run fuzz:access-key                      # 60s default
mise run fuzz:access-key -- -max_total_time=300
mise run fuzz:access-key -- -runs=0           # replay seed corpus only (CI regression)
```

CI is split into a blocking per-PR regression replay and a nightly,
non-blocking bug-finding campaign (`.github/workflows/fuzz.yml`). Both run
on the pinned Rust.

CI runs no sanitizer, because a sanitizer needs a nightly.
`docs/fuzzing.md` says how to run AddressSanitizer by hand.

The guests' ABI (the `(ptr, len)` checks, which compile only for wasm32) is
fuzzed from Go instead: `Fuzz*` targets in `languages/golang/encrypt` and
`languages/golang/auth` call the real guests through wazero, `go test`
replays their seeds, and `mise run go:fuzz` fuzzes them (nightly in
`fuzz.yml`'s `go-fuzz-campaign`, one matrix row per target).
The AEAD crates have no fuzz targets of their own. stack-encrypt's targets
(`check_record`, `term_decode`, `ciphertext_decode`) reach parts of them.
`ciphertext_decode` runs the transport decoder of `recipher-frame`.
`fuzz.yml` replays every target when the AEAD crates change.
Go fuzzes the decoders of its frame codec
with four targets in `languages/golang/encrypt/frame`: `FuzzUnmarshal`,
`FuzzUnmarshalCipherText`, `FuzzDecodeCipherText`, and
`FuzzUnmarshalStorage`. `go test` replays
their seeds, and the nightly `go-fuzz-campaign` job fuzzes them.
`recipher-normalize`, `vitaminc-prf` and `vitaminc-ore` have no fuzz
targets either. `fuzz.yml` replays stack-encrypt's targets when they change
too.
Full walkthrough — layout, adding a target, the CI split — in
[`docs/fuzzing.md`](docs/fuzzing.md). For cargo-fuzz mechanics (sanitizers,
corpus, crash triage) use the Trail of Bits `cargo-fuzz` skill rather than a
repo-local one.

### Miri

The guest ABI crate (`packages/stack-guest-abi`) is the one place under
`languages/golang` that hands raw pointers to the Go host and rebuilds owned
buffers from them. Its unit tests run under Miri with strict provenance:

```bash
mise run miri:stack-guest-abi           # nightly + the miri component
```

That covers the code that turns a host `(ptr, len)` pair into a slice
(`memory.rs`, run over a buffer the test owns), the buffer registry, and the
reclaim of the transport's response buffers, as well as the headers and the
status table. Miri cannot run wasm, so the `memory_size` intrinsic and the
host imports stay outside it. The code that calls them (`abi.rs`,
`transport::send`, and the guests' own `abi.rs` and `host.rs`) reads through
no host pointer itself: it hands each one, or each address the host wrote into
an out-slot, to the checked code (`memory`, the buffer registry, or the
transport's response reclaim). Its hostile-input behaviour is pinned from the
Go side (`mise run go:test`). Keep new pointer handling in
`stack-guest-abi`, where Miri reaches it, not in a guest.

Miri and the sanitizers do not run on the AEAD crates, `recipher-normalize`,
`vitaminc-prf` or `vitaminc-ore`. All six deny or forbid `unsafe_code`. vitaminc ran neither
on them. It ran both on `vitaminc-protected`, the crate with the `unsafe`
code. That crate stays in vitaminc. A crate that adds `unsafe` needs both.

### Kani

`recipher-frame`'s storage reader parses bytes that may be corrupt or
tampered with. Its proof harnesses (`src/storage/proofs.rs`, built only
under `cfg(kani)`) prove the pieces it is built from: the header, counts,
scalar and key reads, the depth bound and map-key identity.

```bash
cargo install --locked kani-verifier --version 0.67.0 && cargo kani setup
cargo kani -p recipher-frame --features serde -j 2   # ~10 min
```

`kani.yml` runs them on a pull request that changes the reader or its
proofs, and nightly when anything they compile from changed in the last day.
Kani installs its own nightly and CBMC; the version pin is in `kani.yml`,
not `mise.test.toml`, so no other job installs it.

### Mutation testing

The crates that opt in (stack-auth, stack-encrypt, stack-encrypt-jsonpath,
recipher-aead, recipher-frame, recipher-derive, recipher-normalize,
vitaminc-prf, vitaminc-ore) are mutation-tested with cargo-mutants; config in `.cargo/mutants.toml`. CI (`mutants.yml`)
gates every PR touching them with `--in-diff`: only the lines the PR changes are mutated, and
a surviving mutant fails the job. For now the gate runs only on a pull
request into main, and not on the release pull request. #2017 turns it
back on for every pull request. A full sweep of every one of them is a
manual dispatch of `mutants.yml`, one job per crate. stack-auth and
stack-encrypt can also be swept locally:

```bash
mise run mutants:stack-auth         # ~15 min
mise run mutants:stack-encrypt      # ~60 min
mise run mutants                    # both of the above
```

A non-equivalent surviving mutant means the test suite does not distinguish
the changed behavior; the fix is a test that fails under that mutation, not
an exclusion. Exclude only what the configured test build cannot reach
(proc-macro entry points, wasm32-only modules), or a demonstrably equivalent
replacement such as `Some(Default::default())` for `Some(())`. Document the
reason and match the specific replacement so a reachable, behavior-changing
mutation in the same function stays covered.

### Misuse resistance

Read `.claude/skills/misuse-resistance/SKILL.md` before you design or review
a public API of the stack-* crates. Read it too before you write a doc
example for one, or add a warning or an error to one. The skill ranks the
ways a rule can be enforced, from "impossible to get wrong" down to
"documented". It gives eleven rules for an API that handles keys, secrets or
ciphertext. The skill is a copy from `cipherstash/vitaminc`. Its first
section says which commit it was copied from, and how to update it.

### vitaminc

Read `.claude/skills/vitaminc/SKILL.md` before you write or review Rust that
has a key, a token, a plaintext, or another secret. That covers the stack-*
crates, the Go guests, and every language binding crate. The skill maps each
task to its vitaminc type, such as `Protected<T>` in place of a `String`.
`RECIPES.md` beside it has working code. The skill is a copy from
`cipherstash/vitaminc`, and its first section says how to update it.

The recipes are written for vitaminc 0.10 and its individual crates. Two
places in this repository differ:

- **protect-ffi** pins `vitaminc = "=0.1.0-pre4.2"`, in
  `languages/typescript/packages/protect-ffi/crates/protect-ffi/Cargo.toml`.
  Some recipes use items that version does not have, such as
  `SafeRand::next_below`. Do not copy a recipe into protect-ffi until that
  pin moves to 0.10.
- **The Go encrypt guest** (`languages/golang/encrypt/guest`) has no vitaminc
  dependency of its own. The guest takes vitaminc through `stack-encrypt`'s
  re-exports, so it cannot build against a second vitaminc. Do not add one.

In the root Cargo workspace, a recipe needs these changes before it compiles:

- The workspace has the `vitaminc` facade crate but no direct
  `vitaminc-random` or `vitaminc-password`. Write `vitaminc::random::X` for
  `vitaminc_random::X`.
- The password recipe needs the facade's `password` feature. The workspace
  does not turn it on. Adding it is a dependency change to review.
- `#[derive(Generatable)]` needs `vitaminc-random` as a direct dependency,
  because the code it generates names that crate.
- `futures::executor::block_on` needs the `executor` feature of `futures`.
  `stack-encrypt` and `stack-guest-abi` build `futures` without it.
- The "Compare secrets" and "Keyed hash" recipes end with statements outside
  any function. Put those lines in a function or a `#[test]`.

Two rules the skill does not state yet:

- A type with a secret in it derives `OpaqueDebug` (`vitaminc-protected`),
  as `DataKey` in `packages/stack-kms/src/key.rs` and `JsonPlaintext` in
  `packages/stack-encrypt/src/index/json/plaintext.rs` do. Do not write
  `impl Debug` by hand to hide a value. The derive masks a field or, with
  `#[non_sensitive]`, shows it as it is. Write `Debug` by hand only to show
  something the derive cannot, such as a count or a length. That text must
  still show no secret.
- Use a type the engine or vitaminc already has before you wrap it in a new
  one.

## Designing a language SDK

Read [`docs/sdk-design-principles.md`](docs/sdk-design-principles.md) before you
architect, design or build a language SDK, or change the Go module's public
surface. It holds eight principles for every language SDK and thirteen for the
Go SDK, and the order to apply them in when two disagree.
`packages/stack-encrypt/docs/adr/0008-language-sdk-design-principles.md` records why.

Two terms from it are used across this repository:

- A **binding** is the FFI or WASI interface between the Rust engine and a
  target language.
- A **language SDK** is what users of the target language work with day to day.

Do not call the user-facing library a binding.

## Agent Skills — these ship to customers

`skills/*/SKILL.md` are **published artifacts, not internal notes.** Treat a wrong
sentence in one of them the way you'd treat a wrong line of code:

- `languages/typescript/packages/cli/tsup.config.ts` copies `skills/` into `dist/skills/`, so they ship
  inside the `stash` npm tarball (and the `@cipherstash/wizard` one).
- `installSkills()` (`languages/typescript/packages/cli/src/commands/init/lib/install-skills.ts`) copies the
  per-integration set into the user's `.claude/skills/` or `.codex/skills/` at handoff time.
- `readBundledSkill()` inlines a skill's body into the user's `AGENTS.md` for editor
  agents (Cursor / Windsurf / Cline), and as the Codex fallback for skills that could
  not be copied into `.codex/skills/` (#736). Only `SKILL.md` is inlined — content split
  into sibling files is silently dropped on that path, so keep each `SKILL.md`
  self-sufficient.

**Every change to a package's public API, the CLI command surface, or a user-facing
workflow must check the affected skills in the same PR.** These skills drift silently:
nothing type-checks them, and the damage lands in a customer's repo, not ours.

| If you change… | Check |
|---|---|
| `languages/typescript/packages/cli` commands, flags, or prompts | `skills/stash-cli` |
| `languages/typescript/packages/stack` encryption API, schema builders, subpath exports | `skills/stash-encryption` |
| Drizzle / Supabase / Prisma Next / DynamoDB integrations | `skills/stash-drizzle`, `skills/stash-supabase`, `skills/stash-prisma`, `skills/stash-dynamodb` |
| The rollout/cutover lifecycle (`languages/typescript/packages/migrate`, `stash encrypt *`) | `skills/stash-encryption` and `skills/stash-cli` |
| The deploy sequencing / deploy-gate story, `stash env`, or platform-specific deployment guidance | `skills/stash-deployment` |
| The managed AI platform path (Lovable, v0, Bolt, Replit) — headless auth, non-`postgres` roles, PostgREST limits | `skills/stash-managed-platforms` |
| The `@cipherstash/eql` pin, `eql install`/`eql migration` behaviour, or index-related SQL guidance | `skills/stash-indexing` |
| The EQL operator/domain surface (`eql_v3.query_*` casts, predicate forms) | `skills/stash-postgres` |
| The keyset/client model (`config.keyset`, grants, the ZeroKMS access story) | `skills/stash-zerokms` — the canonical source; other skills should point here rather than restate it |
| Auth strategies (`config.authStrategy`), the `CS_*` variables, lock context, `stash env` / `auth login` behaviour | `skills/stash-auth` — the canonical source; other skills should point here rather than restate it |
| `languages/typescript/packages/stack/src/wasm-inline.ts`, the WASM entry's exports, or `stash env` | `skills/stash-edge` |
| pnpm config, CI workflows, dependency policy | `skills/stash-supply-chain-security` |
| The durable agent rules themselves | `languages/typescript/packages/cli/src/commands/init/doctrine/AGENTS-doctrine.md` |

For CLI changes there is a mechanical check — the command registry is the source of
truth, so diff the skill against it rather than proofreading:

```bash
pnpm --filter stash build
node languages/typescript/packages/cli/dist/bin/stash.js manifest --json
```

Every command and flag named in `skills/stash-cli/SKILL.md` must resolve against that
manifest (the deprecated `db install` / `db upgrade` / `db status` aliases excepted —
they're intentionally absent from the registry).

**The version step moves the release-train pins.** `scripts/sync-skill-pins.mjs`
runs from the root `version` script after `changeset version`. It rewrites every
exact pin of a release-train package in `skills/`, such as
`npx --package=stash@X.Y.Z` and `npm:@cipherstash/stack@X.Y.Z/wasm-inline`, to the
stable version in the tree, so the Version Packages PR carries them. Name an older
release in prose without the `name@X.Y.Z` form, or the script moves it too.

Skills must not contain Linear issue IDs; they're public. GitHub issue numbers are fine.

## Supply Chain Security

This repo applies a set of supply-chain controls (post-install script policy, install cooldown, frozen-lockfile CI, registry pinning, Dependabot cooldown, CODEOWNERS) sourced from [lirantal/npm-security-best-practices](https://github.com/lirantal/npm-security-best-practices). They're validated by `e2e/tests/supply-chain.e2e.test.ts` so silent regressions fail CI. See `skills/stash-supply-chain-security/SKILL.md` for the full guide.

Three rules to remember when editing CI or pnpm config:

1. **CI uses `pnpm install --frozen-lockfile`.** Don't drop the flag.
2. **Adding to `pnpm.onlyBuiltDependencies` is an audit decision** — vet the package and explain the addition in the PR.
3. **Don't commit auth tokens in `.npmrc`.** Tokens belong in user-level `~/.npmrc` or environment variables.

## Key Concepts and APIs

- **Initialization**: `Encryption({ schemas })` is the single client factory. It requires at least one concrete EQL v3 `encryptedTable` and returns `EncryptionClient<S>`, whose model and query types are derived from that schema tuple. The `EncryptionV3`, `typedClient`, `EncryptionClientFor`, and nominal-client surfaces have been removed.
- **Schema**: Define tables/columns with `encryptedTable` and the `types.*` concrete-domain factories from `@cipherstash/stack/eql/v3` (`types.TextSearch`, `types.IntegerOrd`, `types.Json`, …) — each domain's query capabilities are fixed by its type; there are no chainable capability tuners. Build the client with `Encryption` (import `Encryption`, `encryptedTable`, and `types` from `@cipherstash/stack/v3`). Schema authoring and all writes are EQL v3-only; `config.eqlVersion` and the public EQL v2 schema builders have been removed. Both the native and `wasm-inline` clients still decrypt existing v2 payloads. DynamoDB legacy reads use the same v3 table descriptor plus `{ storedEqlVersion: 2 }`, and the table must be one given to `Encryption({ schemas })`; nested v3 fields use a flat dotted column path (`'profile.ssn': types.TextEq(...)`).
- **Operations** (all return Result-like objects and support chaining `.withLockContext(lockContext)` and `.audit()` when applicable):
  - `encrypt(plaintext, { table, column })`
  - `decrypt(encryptedPayload)`
  - `encryptModel(model, table)` / `decryptModel(model)`
  - `bulkEncrypt(plaintexts[], { table, column })` / `bulkDecrypt(encrypted[])`
  - `bulkEncryptModels(models[], table)` / `bulkDecryptModels(models[])`
  - `encryptQuery(value, { table, column, queryType?, returnType? })` for searchable queries
  - `encryptQuery(terms[])` for batch query encryption
- **Identity-aware encryption**: Authenticate the client as the end user with `OidcFederationStrategy` (`config.authStrategy`, re-exported from `@cipherstash/stack`), then chain `.withLockContext({ identityClaim })` on operations to bind the data key to a claim. The same claim must be used for encrypt and decrypt. (`LockContext.identify()` from `@cipherstash/stack/identity` is deprecated — the strategy now handles token acquisition; `.withLockContext()` also accepts a `LockContext`.)
- **Integrations**:
  - **Drizzle ORM**: `types.*` column factories, `extractEncryptionSchema`, `createEncryptionOperators` from `@cipherstash/stack-drizzle`
  - **Supabase**: `encryptedSupabase` from `@cipherstash/stack-supabase` (EQL v3; `encryptedSupabaseV3` is a `@deprecated` alias)
  - **DynamoDB**: `encryptedDynamoDB` from `@cipherstash/stack/dynamodb`

## Critical Gotchas (read before coding)

- **Native module vs WASM entry**: The default `@cipherstash/stack` entry relies on `@cipherstash/protect-ffi` (Node-API) and must be loaded via native Node.js `require` — if your tooling bundles server code with it, externalize the module. For bundled or non-Node runtimes (Deno, Bun, Cloudflare Workers, Supabase Edge Functions), use `@cipherstash/stack/wasm-inline` instead: it inlines the WASM build into the JS bundle, so no externalization is needed. See the bundling guide: https://cipherstash.com/docs/stack/deploy/bundling
- **Do not log plaintext**: The library never logs plaintext by design. Don't add logs that risk leaking sensitive data.
- **Result shape is contract**: Operations return `{ data }` or `{ failure }`. Preserve this shape and error `type` values in `EncryptionErrorTypes`.
- **Encrypted payload shape is contract**: Keys like `c` in the EQL payload are validated by tests and downstream tools. Don't change them.
- **Exports must support ESM and CJS**: Each package's `exports` maps must keep both `import` and `require` fields. Don't remove CJS. The one standing exception is `@cipherstash/auth`'s `./wasm`, `./wasm-inline`, `./cookies`, `./next` and `./start` entries, which are ESM-only by design (they target ESM-native runtimes, and `./start` sits on TanStack Start, which is itself ESM-only); its root entry keeps a CJS build. Do not add another ESM-only entry without writing it down here.

## Development Workflow

- **Formatting/Linting**: Use Biome

```bash
pnpm run code:fix    # format + lint, auto-fixing what it can
pnpm run code:check  # read-only; this is what CI runs
```

  CI runs `code:check` (in `tests.yml`) and gates on **errors** — warnings are
  allowed (tracked for tightening). So `code:fix` must leave the tree
  error-free before you push.

  A Biome GritQL plugin (`biome-plugins/no-type-erasing-assertions.grit`) warns
  on `as any` / `as never` / `as unknown` in `src` — type-erasing assertions that
  silence the checker instead of narrowing. Fix the type or use a specific
  assertion; suppress a deliberate case with `// biome-ignore lint/plugin:
  <reason>`. The plugin is scoped to source via an `overrides` entry in
  `biome.json` (test/integration files excluded) — see the plugin file's header
  for why it must be scoped-in rather than globally-enabled-and-exempted.

- **Build**: `pnpm run build` (Turborepo + tsup per package)
- **Test**: `pnpm --filter <pkg> test` for targeted iterations
- **Releases**: Use Changesets

```bash
pnpm changeset        # create a changeset
pnpm changeset:version
pnpm changeset:publish
```

### Writing tests

- Use Vitest with `.test.ts` files under each package's `__tests__/`.
- Import `dotenv/config` at the top when tests need environment variables.
- Prefer testing via the public API. Avoid reaching into private internals.
- Some tests have larger timeouts (e.g., 30s) to accommodate network calls.
- `languages/typescript/packages/cli` has a second suite — pty-driven E2E tests under
  `languages/typescript/packages/cli/tests/e2e/**` run via `pnpm --filter stash
  test:e2e` (requires a build). See `languages/typescript/packages/cli/AGENTS.md` for when to
  add or update them.
- **`tests.yml` gates its live jobs on what a pull request changes.** Its
  `changes` job skips `run-tests`, `e2e-tests`, `wasm-e2e-tests` and
  `run-tests-bun` when every changed file sits in a tree they cannot read
  (the Go module, the Stack Encrypt crates, EQL's SQL and Rust outside the
  compiled `eql-bindings` files, docs, other workflows). A test that reads a
  path in one of those trees would be skipped on the change that breaks it:
  `scripts/__tests__/tests-workflow-gate.test.mjs` scans for that and fails.
  Checks that read the whole tree (the lint scripts, `test:scripts`, the
  release gate, the suites that read workflow files) run in the ungated
  `repo-checks` job instead.

## Bundling and Deployment Notes

- Two deployment paths:
  - **Native (default entry)**: keep `@cipherstash/protect-ffi` external and loaded via Node's runtime require — e.g. Next.js `serverExternalPackages`. Covers Node servers where native modules are fine.
  - **WASM (`@cipherstash/stack/wasm-inline`)**: designed to be bundled — no native module, no externalization. Use for edge/serverless runtimes (Deno, Bun, Cloudflare Workers, Supabase Edge Functions) or wherever bundler externalization is awkward.
- For SST/serverless and npm-lockfile-v3 quirks on Linux, see the bundling guide: https://cipherstash.com/docs/stack/deploy/bundling

## Adding Features Safely (LLM checklist)

1. Identify the target package(s) in `languages/typescript/packages/*` and confirm whether changes affect public APIs or payload shapes.
2. If modifying `languages/typescript/packages/stack` encryption operations or `EncryptionClient`, ensure:
   - The Result contract and error type strings remain stable.
   - `.withLockContext()` remains available for affected operations.
   - ESM/CJS exports continue to work (don't break `require`).
3. If changing schema behavior (`languages/typescript/packages/stack` schema builders, `@cipherstash/stack/schema`), update type definitions and ensure validation still works in `EncryptionClient.init`.
4. Add/extend tests in the same package. For features that require live credentials, guard with env checks or provide mock-friendly paths.
5. Run:
   - `pnpm run code:fix`
   - `pnpm --filter <changed-pkg> build`
   - `pnpm --filter <changed-pkg> test`
6. If APIs change, update usage examples in this repo and flag that the docs site (cipherstash.com/docs, maintained separately) needs a corresponding update.
7. **Keep the meta files honest.** If your change adds/removes/renames a
   package, example, skill, or subpath export, update the Repository
   Layout in this file and the package list in `SECURITY.md` in the
   same PR. These files have drifted badly before; don't let them.

8. **Check the skills.** If you changed a package's public API, the CLI
   command surface, or a user-facing workflow, open the affected
   `skills/*/SKILL.md` and fix anything your change made wrong — in the
   same PR. Skills ship inside the `stash` tarball and are copied into
   customer repos, so drift here becomes wrong guidance in someone
   else's codebase. See "Agent Skills — these ship to customers" above
   for the package→skill map and the `stash manifest --json` check.

9. **Add a changeset before opening or finalising the PR** when the
   change affects a published package's public behaviour or surface
   (new feature, bug fix, breaking change, UX-visible tweak). Run
   `pnpm changeset` (interactive) or hand-write a markdown file under
   `.changeset/` matching the existing format:

   ```
   ---
   '@cipherstash/<pkg>': minor   # or patch / major
   ---

   <user-facing description of what changed and why>
   ```

   The repo's `changeset-bot` GitHub app posts a "🦋 No Changeset
   found" warning on PRs missing one. Skip changesets only for
   internal-only changes (test-only PRs, internal refactors with no
   observable behaviour change, repo tooling). When in doubt, add
   one — releases use Changesets to drive version bumps and
   `CHANGELOG.md` entries, so a missing changeset means the change
   ships invisibly.

   A skills-only change is **not** internal: `skills/` ships inside the
   `stash` tarball, so it needs a `stash` patch changeset.

## Review guidelines

These apply to every agent that reviews a pull request here, human-prompted
or automated (Codex, Copilot, CodeRabbit, Claude Code's `/code-review`).

### Known non-findings

These are deliberate design decisions, recorded in ADRs. Do not report them
as defects or security issues, and do not change code to "fix" them. If a
change seems to need one reversed, say so and link the ADR.

- **A sealed container's membership, order and length are not
  authenticated.** Each leaf is bound to its context, its map key, its role
  (single value or sequence element), its type tag and the wire version. But
  which entries a stored map holds, and a stored sequence's order, length
  and duplicates, are deliberately not bound: stored values are database
  rows and columns, which come back in any order and in part. A target that
  refuses a container's shape (a missing field, say) is a shape mismatch,
  `Error::OpenedType`, not tampering, `Error::Aead`. Stricter authentication
  will be opt-in, through named types. See
  `packages/stack-encrypt/docs/adr/0010-what-a-stored-value-authenticates.md`
  and `recipher-aead`'s ADR 0002,
  `packages/recipher-aead/docs/adr/0002-leaves-are-authenticated-container-membership-and-order-are-not.md`.
- **A passthrough field is not authenticated.** It is stored in the clear,
  by definition, and comes back as the store holds it. A plan's context
  field is the exception: every other field is sealed under it, so a change
  to it is caught. Same ADR.
- **Two leaves sealed under the same context are interchangeable between
  rows.** Binding a value to its row is the caller's choice of context (a
  row id or tenant in it). Same ADR.
- **An element of `sequence().each(..)` is sealed as a single value, and
  nothing binds its position.** A sequence in a declaration is a batch:
  many rows, or many values, in one call. The declaration inside
  `each(..)` seals each element alone and opens it alone. Three things
  follow. An element does not have the role of a sequence element. An
  empty sequence has no sealed marker. An element can be exchanged with a
  single value under the same context. The role of each element is a
  single value, by design, so the leaf's role is still bound. A sequence
  never binds positions. A wrapper type will bind them for a caller who
  asks. That type does not exist yet. See ADR 0010, amended 2026-12-23.

A finding that a *leaf* is not bound to its context, key, role, type or
version is a real defect: report it.

## Useful Links

- `README.md` for quickstart and feature overview
- `languages/typescript/packages/cli/AGENTS.md` for CLI-specific guidance
- `e2e/README.md` for the cross-package E2E suite
- `skills/*/SKILL.md` for per-integration agent guides
- `docs/sdk-design-principles.md` for the language SDK design principles
- User-facing docs (concepts, reference, how-to) live on the docs site:
  - https://cipherstash.com/docs
  - https://cipherstash.com/docs/stack/quickstart
  - https://cipherstash.com/docs/stack/reference
  - https://cipherstash.com/docs/stack/deploy/bundling

## Troubleshooting

- Module load errors on Linux/serverless: switch to `@cipherstash/stack/wasm-inline`, or review the bundling guide (https://cipherstash.com/docs/stack/deploy/bundling).
- Can't decrypt after encrypting with a lock context: ensure the exact same lock context is provided to decrypt.
- Tests failing due to missing credentials: provide `CS_*` env vars; lock-context tests are skipped without `USER_JWT`.
- Performance testing: prefer bulk operations (`bulkEncrypt*` / `bulkDecrypt*`) to exercise ZeroKMS bulk speed.
