# Fuzzing (cargo-fuzz / libFuzzer, and Go)

How the repo fuzzes its public, untrusted-input parsers, how to run a
target locally, and how to add a new one. The short-form recipe lives in
[`AGENTS.md`](../AGENTS.md); this is the longer explanation.

For background on cargo-fuzz itself — sanitizers, corpus management,
structure-aware fuzzing with `arbitrary`, triaging crashes — use the
[`cargo-fuzz` skill](https://github.com/trailofbits/skills) (Trail of
Bits). We deliberately do **not** maintain our own fuzzing skill; that
skill is the reference, and this doc only covers what's repo-specific.

## What we fuzz and why

We fuzz the parsers that turn **untrusted caller-supplied input** — strings
from a caller, or bytes read back from storage — into domain types. The invariant under test is always the same: parsing
arbitrary input must **never panic** — malformed input must return an
`Err`, not crash the process.

Current targets:

| mise task            | crate         | target binary         | parses                                        |
|----------------------|---------------|-----------------------|-----------------------------------------------|
| `fuzz:access-key`    | `stack-auth`  | `access_key_parse`    | `AccessKey` (`CSAK<key_id>.<key_secret>`)     |
| `fuzz:jwt-decode`    | `stack-auth`  | `jwt_decode`          | JWT claims (`Token::fuzz_decode_claims`)      |
| `fuzz:client-key`    | `stack-kms`   | `client_key_encoded`  | `ClientKey::from_encoded_v1` (hex or base64)  |
| `fuzz:sealed-value`  | `stack-encrypt` | `sealed_value_decode` | `SealedValue::from_bytes` (frozen v1 leaf); accepted input must re-encode to itself |
| `fuzz:term-decode`   | `stack-encrypt` | `term_decode`       | the SEM term decoders (`EqualityTerm`, `MatchTerms`, `OreTerm`, `OpeTerm` `from_bytes`) |
| `fuzz:check-record`  | `stack-encrypt` | `check_record`      | `dynamic::record::check_record` over an `Arbitrary`-derived plan and tree, against a model of the record rules (structure-aware) |
| `fuzz:json-text`     | `stack-encrypt` | `json_text`         | `json::parse_text`, the boundary parser for a language SDK's JSON document, against serde_json: it reads what serde_json reads to the same value, refuses beyond it only repeated members and out-of-range integers, and what it reads writes back to itself |
| `fuzz:json-wire`     | `stack-encrypt` | `json_wire_decode`  | the JSON index's wire decoders (`JsonDocument`, `JsonNode`, `JsonSelectorSet`, `JsonLeafQuery` from JSON text; `JsonHeader::from_bytes`), over base64 tags and base85 ciphertexts; an accepted document or node must round-trip through its wire form |
| `fuzz:label-parse`   | `stack-encrypt` | `label_parse`       | `Label::parse` and `Label::new`, which read a binding's names and a context field's value: a label renders back to the text it was read from, and a refusal names a segment that shows its reason |
| `fuzz:ciphertext-decode` | `stack-encrypt` | `ciphertext_decode` | `recipher_frame::decode_ciphertext`, the transport decoder of a ciphertext tree, with its label nodes: an accepted tree is written back as the same bytes, and the value of each label is read as decryption reads it. It also reads the bytes as the output of a record, with `DynamicDeclaration::read_transport` |
| `fuzz:label-value` | `stack-encrypt` | `label_value` | the reader of a label's value (`context::fuzz_value_in`, behind the `fuzz` feature): a value it reads is written to a frame and read back as itself |
| `fuzz:dynamic-declaration` | `stack-encrypt` | `dynamic_declaration` | `dynamic::DynamicDeclaration` and `dynamic::DynamicGivenValues`: a dynamic declaration that a language SDK sends, and the values of one call, as JSON or as a transport frame (the first byte picks the form). A declaration that it reads is written to a frame and read back as itself, and to JSON when it was read from JSON |

Each target is a few lines — `libfuzzer-sys` hands a `&str` (or `&[u8]`
for the byte decoders) to the parser via the `arbitrary` crate:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    let _ = s.parse::<stack_auth::AccessKey>();
});
```

When the code under test isn't a public `FromStr` — e.g. the JWT claims
decoder, whose entry points are `pub(crate)` — we don't widen the real
API. Instead the crate exposes a thin **fuzz-only** entry point behind a
`fuzz` Cargo feature (`Token::fuzz_decode_claims`), and the fuzz crate
enables that feature on its dependency (`features = ["fuzz"]` in
`fuzz/Cargo.toml`). Using a Cargo *feature* rather than `#[cfg(fuzzing)]`
keeps `fuzz` a known cfg, so it never trips the `unexpected_cfgs` lint
under CI's `-D warnings`.

## Layout

Each fuzzed crate has a `fuzz/` subdirectory that is a **detached
workspace** — its `Cargo.toml` ends with an empty `[workspace]` table so
the `libfuzzer-sys` dependency and the cargo-fuzz build never touch the
main monorepo workspace, and it is **not** a member of the root
`Cargo.toml`:

```
packages/stack-auth/fuzz/
  Cargo.toml                 # detached workspace, cargo-fuzz = true
  Cargo.lock                 # tracked, so `--locked` and Dependabot see it
  fuzz_targets/*.rs          # one file per target binary
  corpus/<target>/*          # committed seed inputs (valid examples)
packages/stack-kms/fuzz/
packages/stack-encrypt/fuzz/
  …
```

The committed `corpus/<target>/` seeds are valid examples of each format.
They give the fuzzer (and the CI regression replay) a starting point, and
the scheduled campaign grows the corpus from there.

## Running locally

The `fuzz:*` tasks need no nightly toolchain. They run on the Rust that
the root `mise.toml` pins, the same Rust as every other Rust task here.
`mise` also provides the `cargo-fuzz` binary: `cargo:cargo-fuzz` in
`mise.test.toml`. The tasks load it with `mise x --env test`.

cargo-fuzz needs a nightly only for a sanitizer, for `--careful` and for
`--build-std`, because those pass `-Z` flags to rustc. Its default
sanitizer is AddressSanitizer, so its own README says that it needs a
nightly. The tasks pass `--sanitizer none`. With that flag, cargo-fuzz
passes only flags that stable Rust accepts.

Run a target via its `mise` task (60s by default):

```bash
mise run fuzz:access-key
```

Override the duration by appending another libFuzzer flag — the last
value of a repeated flag wins:

```bash
mise run fuzz:access-key -- -max_total_time=300
```

Replay only the committed seed corpus without fuzzing (what CI's
regression job does):

```bash
mise run fuzz:access-key -- -runs=0
```

The tasks pin `--sanitizer none`. The fuzzed crates deny unsafe code,
and a run with no sanitizer makes about twice as many inputs. The tasks
also pin `--target $(rustc … host)`. The cargo-fuzz binary can be an
x86_64 build under Rosetta on Apple Silicon. Without the flag, it then
picks the wrong target and fails to find `std`.

A crash drops a reproducer into `fuzz/artifacts/<target>/`. To run that
one input again, run this from the crate's folder, such as
`packages/stack-auth`:

```bash
mise x --env test -- cargo fuzz run <target> --sanitizer none <path-to-reproducer>
```

### With AddressSanitizer, on a nightly

The crates that we fuzz deny unsafe code. Some of their dependencies
contain unsafe code, such as the SIMD decoder in `base85-simd`. A memory
error in that code may not crash the process, so a run with no sanitizer
can miss it.

AddressSanitizer reports such an error. CI does not run it. You can run
it by hand on a nightly toolchain:

```bash
rustup toolchain install nightly --profile minimal
cd packages/stack-encrypt
mise x --env test -- cargo +nightly fuzz run <target> --sanitizer address
```

On Apple Silicon, add `--target aarch64-apple-darwin` for the reason
above.

## CI (`.github/workflows/fuzz.yml`)

The cargo-fuzz jobs run on the Rust that the root `mise.toml` pins. The
jobs have deliberately different roles:

- **fuzz-regression** (`pull_request`, **blocking**): builds every
  harness — which catches harness/API drift, e.g. a changed `FromStr`
  signature — and replays the committed seed corpus with `-runs=0`. This
  is deterministic (no fuzzing), so it's safe to gate PRs: it fails only
  if a harness stops compiling or a committed corpus input crashes.

- **fuzz-campaign** (`schedule` nightly + `workflow_dispatch`,
  **non-blocking**): the actual time-boxed bug-finding run. A timed fuzz
  run is nondeterministic, so it must not gate PRs. The corpus is
  persisted across runs via `actions/cache` (write-once key + prefix
  `restore-keys`) so coverage compounds, minimized with `cargo fuzz cmin`
  to stay small, and any crash reproducer is uploaded as an artifact.

- **go-fuzz-campaign** (`schedule` nightly + `workflow_dispatch`,
  **non-blocking**): the same for the Go fuzz targets (see below), one job
  per target. Their regression replay is plain `go test`, in
  `tests-golang.yml`.

The `pull_request` trigger is path-filtered to `packages/stack-auth/**`,
`packages/stack-kms/**`, `packages/stack-encrypt/**`, the root `Cargo.toml`,
`Cargo.lock` and `mise.toml`, and the workflow file, with `!**.md` / `!**.example` excludes last so docs-only changes are
skipped.

## Go: fuzzing the guests' ABI from the host

The Go module in `languages/golang` runs two WASI guests (the stack-encrypt
guest and the credential guest). Every export reads its input through a
`(ptr, len)` pair, and the guests share one rule for those pairs, in
`packages/stack-guest-abi/src/abi.rs`: a pair outside linear memory is
refused with `STATUS_ENCODING` before anything reads it, and a pair inside
a buffer the host owns is read as bytes, whatever they hold. The code that
checks the pairs only compiles for wasm32, so cargo-fuzz and Miri cannot
reach it. Go's native fuzzing calls the real guests through wazero instead.

| Go fuzz target | package | what it calls |
|---|---|---|
| `FuzzGuestExportPairs` | `encrypt` | one export of the stack-encrypt guest (the deterministic-kms test build), with one pair replaced by the fuzzed bytes, a sub-range of them, or a pair outside memory. The exports cover each way the guest reads input: borrowed (`se_plan_check`, `se_keyset`, `se_decrypt_record`), borrowed then wiped (`se_cipher_init`), and taken as plaintext (`se_term`, `se_encrypt_record`, `se_resume`). The other parameters are what the public API sent, recorded through it, so a fuzzed call gets past the checks it did not change. |
| `FuzzGuestBufferRegistry` | `encrypt` | `se_alloc` and `se_dealloc` against a model of the buffer registry: frees with the wrong length, double frees, pointers beside a live buffer, pointers outside memory, and allocations too large to make. Every live buffer must stay allocated and unchanged. |
| `FuzzAuthGuestExportPairs` | `auth` | the credential guest's one- and two-input exports (`sa_auth_validate_crn`, `sa_has_token`, `sa_workspace_dir`, `sa_lock_path`), as above. None writes to the profile. |

Each call must not trap, must answer `STATUS_ENCODING` for a pair outside
memory and a defined status (not `STATUS_INTERNAL`) or an output inside
memory otherwise, and must leave an instance that still answers. The shared
rules live in `languages/golang/internal/guest/hostile.go`.

Go's fuzzer is guided by coverage of Go code only. wazero compiles the
guest to native code it does not instrument, so the fuzzer cannot see which
of the guest's branches an input reached, and mutates close to blindly
there. That is why every target starts from a valid call: the seeds, and
the parameters recorded through the public API, put each input one change
away from a call the guest accepts.

The fuzz tests never pass a pair inside memory but outside the host's own
buffers. That breaks the host's side of the contract: an export that wipes
its input would zero the guest's own memory.

## Go: fuzzing the frame codec

The Go frame codec, `languages/golang/encrypt/frame`, decodes bytes that
the guest wrote and blobs read from a database. The decoders treat that
input as hostile. Three fuzz targets check two rules for each decoder:

- The decoder must not panic.
- Any input that the decoder accepts must be written back as the same
  bytes.

Some changes to the bytes are allowed, because a Go value cannot avoid
them. For example, an `undefined` comes back as null. A timestamp in
seconds, milliseconds, or microseconds comes back in nanoseconds.

The targets need no guest. The seeds come from two files: the value corpus,
`conformance/recipher-aead/value-conformance.json`, and the storage corpus,
`packages/recipher-frame/testdata/storage-v1.json`.

| Go fuzz target | package | what it decodes |
|---|---|---|
| `FuzzUnmarshal` | `encrypt/frame` | a value frame (`Unmarshal`) |
| `FuzzCipherTextRoundTrip` | `encrypt/frame` | a ciphertext tree (`DecodeCipherText` with a visitor that builds every node), written back with `EncodeCipherText` in canonical form |
| `FuzzDecodeCipherText` | `encrypt/frame` | a ciphertext tree (`DecodeCipherText`), read by visitors that read every node, only the root, and part of the tree; all three must agree |
| `FuzzUnmarshalStorage` | `encrypt/frame` | a storage blob (`UnmarshalStorage`) |

## Running the Go targets

Run them with mise. Build the guests first for the targets that call a
guest. The targets of the frame codec need no guest.

```bash
mise run wasm:guest:build:deterministic
mise run wasm:auth-guest:build
mise run go:fuzz                                   # every target, 60s each
GO_FUZZ=FuzzGuestBufferRegistry GO_FUZZTIME=5m mise run go:fuzz
```

Plain `go test` replays each target's seeds and its committed corpus under
`testdata/fuzz/<target>/`, so `go:test` is the regression run on every pull
request. A failing input is written there; commit it once the bug is fixed.
The nightly `go-fuzz-campaign` job in `fuzz.yml` runs `go:fuzz` once per
target, with `GO_FUZZ` set from its matrix, and keeps each target's
generated corpus (`$(go env GOCACHE)/fuzz`) in the Actions cache. A new
`Fuzz*` function needs a row in that matrix;
`scripts/__tests__/crates-ci.test.mjs` fails until it has one.

## Adding a new target

1. Pick the crate whose parser you're fuzzing and add a target file under
   `packages/<crate>/fuzz/fuzz_targets/<name>.rs` (copy an existing one).
2. Register it as a `[[bin]]` in that crate's `fuzz/Cargo.toml`.
3. Commit at least one valid seed under `fuzz/corpus/<name>/`.
4. Add a `fuzz:<slug>` task in the crate's `tasks.toml` mirroring the
   existing ones (`cargo fuzz run` with no `+toolchain`,
   `--sanitizer none`, host `--target`).
5. Add the target to **both** matrices in `fuzz.yml` — the regression
   `include` (task + slug) and the campaign `include` (task, slug, dir,
   target).

If the entry point is `pub(crate)`, add a `fuzz`-feature-gated shim
rather than widening the public API (see `Token::fuzz_decode_claims`
above), and enable that feature on the dependency in `fuzz/Cargo.toml`.

If the parser can only build for a non-native target, note it as future
work rather than wiring a native target — cargo doesn't gate
`[target.'cfg(…)']` deps on `--cfg fuzzing`, so it needs a wasm-target
build. `fuzz:jwt-decode` covers the native `jsonwebtoken` decode path;
the hand-rolled wasm base64/JSON decoder (whose `base64` dep is
wasm32-only) is not yet fuzzed for this reason.
