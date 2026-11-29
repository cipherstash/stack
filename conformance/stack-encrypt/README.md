# Stack Encrypt conformance

This directory holds a shared test contract for Stack Encrypt bindings. The
[implementation plan](../../docs/plans/2026-10-31-stack-encrypt-conformance.md)
sets out the wider work; [coverage.md](coverage.md) maps existing evidence and
gaps. These profiles are **experimental**, not certification of an entire SDK.

## Files

Each file in `v1/` is named `<profile>.<role>.json`. `<profile>` is the exact
`profile` value in the file's header, so searching for a profile ID finds every
file that belongs to it. `v1/` is the corpus format version, which is separate
from each profile's own version. `<role>` is one of:

- `cases`: the shared, language-neutral cases that every runner executes. When
  an expectation is a category rather than bytes, such as an error class or a
  retrieval count, it is written in the case itself.
- `expected.<producer>`: frozen outputs keyed by the case IDs in `cases`,
  produced by `<producer>`. `rust-native` is the native Rust engine. Only the
  producer regenerates this file, deliberately; runners compare against it.
- `inputs.<runner>`: extra inputs keyed by case ID that only `<runner>` needs,
  such as Go host values that have no language-neutral form.
- `enrollment`: the profile's requirement IDs mapped onto existing compiled
  tests that are its evidence, rather than cases of its own.

Every file has a `version` and `profile` header. An `expected` file also names
its `producer`, and an `inputs` file names its `runner`.
`scripts/__tests__/stack-conformance-ci.test.mjs` fails on a file that breaks
these rules.

| File | Role | Rust reader | Go reader |
|---|---|---|---|
| `record-scalars-v1.cases.json` | cases | `tests/conformance.rs` | `conformance_test.go` |
| `record-scalars-v1.expected.rust-native.json` | expected | `tests/conformance.rs` (writes it) | `conformance_test.go` |
| `record-declarations-v1.cases.json` | cases | `tests/declarations.rs` | `declaration_conformance_test.go` |
| `record-declarations-v1.inputs.go.json` | Go inputs | — | `declaration_conformance_test.go` |
| `record-reads-v1.cases.json` | cases | `tests/read_conformance.rs` | `read_conformance_test.go` |
| `record-runtime-v1.cases.json` | cases | `tests/runtime_conformance.rs` | `runtime_conformance_test.go` |
| `record-contexts-v1.cases.json` | cases | `tests/context_conformance.rs` | `context_conformance_test.go` |
| `record-contexts-v1.expected.rust-native.json` | expected | `tests/context_conformance.rs` (writes it) | `context_conformance_test.go` |
| `record-context-boundaries-v1.cases.json` | cases | `tests/context_conformance.rs` | `context_conformance_test.go` |
| `record-bindings-v1.cases.json` | cases | `tests/binding_conformance.rs` | `binding_conformance_test.go` |
| `record-bindings-v1.expected.rust-native.json` | expected | `tests/binding_conformance.rs` (writes it) | `binding_conformance_test.go` |
| `record-values-v1.cases.json` | cases | `tests/value_conformance.rs` | `value_conformance_test.go` |
| `record-query-refusals-v1.cases.json` | cases | `tests/query_refusal_conformance.rs` | `query_refusal_conformance_test.go` |
| `record-raw-frames-v1.cases.json` | cases | `tests/raw_frame_conformance.rs` | `raw_frame_conformance_test.go` |
| `single-value-v1.cases.json` | cases | `tests/single_value_conformance.rs` | — (pending, issue #2010) |
| `single-value-v1.expected.rust-native.json` | expected | `tests/single_value_conformance.rs` (writes it) | — (pending, issue #2010) |
| `artifact-exchange-v1.cases.json` | cases | `tests/exchange_conformance.rs`, run by `scripts/stack-exchange-conformance.mjs` | `exchange_conformance_test.go`, run by `scripts/stack-exchange-conformance.mjs` |
| `eql-json-v1.cases.json` | cases | `tests/json_operators.rs`; EQL's `tests/encryption/tests/json_tree_data_plan.rs` | `json_conformance_test.go` |
| `eql-json-v1.enrollment.json` | enrollment | `scripts/stack-eql-conformance.mjs` runs the tests it names | `scripts/stack-eql-conformance.mjs` runs the tests it names |
| `lifecycle-v1.enrollment.json` | enrollment | `scripts/stack-lifecycle-conformance.mjs` runs the tests it names | `scripts/stack-lifecycle-conformance.mjs` runs the tests it names |
| `fixture-enrollment.json` | index | `tests/common/mod.rs` | `fixture_conformance_test.go` |

Rust readers are under `packages/stack-encrypt/`; Go readers are under
`languages/golang/encrypt/`; EQL's are under `packages/eql/`.

### Other readers

These files read or copy cases, and are not runners:

| File | Profile | What it reads |
|---|---|---|
| `languages/typescript/packages/recipher-js/value-napi/tests/testdata/corpus-frames.json` | `record-values-v1`, `record-scalars-v1` | The frames of the corpus cases that the TypeScript value bridge must write. It also holds the text and spellings of each UUID case of `record-scalars-v1`, which `tests/frames.cjs` writes a frame from. `tests/frames.cjs` regenerates it with `RECIPHER_UPDATE_FIXTURES=1`, and `scripts/__tests__/recipher-js-frame-parity.test.mjs` holds it to the corpus. |
| `scripts/__tests__/stack-exchange-conformance.test.mjs` | `record-values-v1` | The IDs of the positive cases, to build test artifacts. |
| `scripts/__tests__/stack-eql-conformance.test.mjs` | `eql-json-v1` | The documents and the reasons of `invalid_documents`. |
`fixture-enrollment.json` is the one file not named after a profile: it maps
requirement IDs of several profiles onto existing fixtures and tests (see
[the fixture contract](fixture-contract.md)), and
`scripts/stack-conformance-selection.mjs` reads it to choose the Go tests that
`mise run test:conformance` runs.

## Run

From the repository root, with the pinned mise tools installed:

```sh
mise run wasm:guest:build:deterministic
mise run wasm:guest:build
mise run test:conformance
```

No credentials or database are required. The task refuses a missing test guest.
It runs native Rust against frozen vectors, Go against the same vectors, then
native Rust against the ciphertexts Go has just produced. It never regenerates
expectations. CI also runs the Go cases on its other supported host platforms.
The same task runs the shared declaration acceptance/rejection corpus in both
languages, with native observations of normalization. It also runs the shared
runtime, read, context, value-boundary, query-refusal and raw-frame cases, and
enrolls the existing value-kind, context-field and query-operator
fixtures described below. It ends with the fresh artifact exchange in both
directions (`test:conformance:exchange`, which also needs the deterministic
EQL guest). Set no fixture-update variables when checking conformance.

The task runs the single-value cases in native Rust only, because the Go
runner of that profile is pending.

The Rust runner is `packages/stack-encrypt/tests/conformance.rs`; the Go runner
is `languages/golang/encrypt/conformance_test.go`. Go calls the record interface
used by generated code. Testing public SDK declarations is a separate layer.
Python and TypeScript runners are pending; their absence is not a passing result.

## Fresh artifact exchange

The [exchange contract](exchange-contract.md) defines `artifact-exchange-v1`:
in one run, Rust writes and Go opens, and Go writes and Rust opens, every
value kind at its edges, a structural record with passthrough and index
terms, whole-value opaque blobs and EQL v4 rows. Decrypted values and the
consumer's own derived query terms are compared, never ciphertext bytes.
`mise run test:conformance:exchange` fails on a missing runner or guest and
on an empty fresh output, and its report records the producer SDKs, engines,
backends, guests and storage versions. It lists the one released-version
combination the API plan requires, Go rc.3 data read by this checkout, as not
yet run; the others wait on the compatibility policy. Python and TypeScript
are listed as not enrolled.

## Lifecycle, cleanup and key I/O

The [lifecycle contract](lifecycle-contract.md) maps native/Go ownership,
cancellation, partial-output cleanup, diagnostics, validation-before-I/O and
batching evidence. Run `mise run test:conformance:lifecycle` on a supported Unix
host with the normal and deterministic guests built. Reports retain known
cleanup gaps and unobserved behavior alongside the passing requirements.

## EQL and JSON operations

The [EQL/JSON contract](eql-json-contract.md) enrolls resolver capabilities,
document writes, queries, extraction reads, subtree reads, reads of one
child checked against its parent, element-match, and predicate matching. The
contract reuses the native, Go, and independent PostgreSQL suites. The
contract also shares write and predicate case data. Run `mise run test:conformance:eql` and the separate
required `test:conformance:eql:postgres` task; see the contract for guest builds,
disposable database setup, intentional SQL differences and version reports.

## Context composition and expectations

The [context contract](context-contract.md) covers ordered scopes, bindings, canonical
context encodings, typed/generated API calls, stored-context expectations,
tampering and preflight boundaries. The required command runs the new
`context_conformance` Rust binary and `TestContextConformance` /
`TestContextBoundaries` Go runners, together with native `plan_grammar` and
existing context-field fixture tests.

## Existing value-kind and query-operator fixtures

The [fixture contract](fixture-contract.md) defines `record-value-kinds-v1` and
`record-query-operators-v1`. Their [enrollment index](v1/fixture-enrollment.json)
maps stable requirement IDs to the existing Rust and Go tests. The fixtures
remain under `packages/stack-encrypt/tests/fixtures`; no vectors are copied.

These profiles cover the represented narrow/128-bit integers, dates,
timestamps, decimals, equality/order terms, query operand metadata, match
verification and fetch limits. They preserve typed Rust and generated Go API
checks. The task runs the existing tests directly, and a missing guest fails
when conformance is required. The ordinary CI suites already execute them.

This is representative fixture coverage, not an exhaustive type/operator
matrix. The value-boundary and query-refusal profiles below widen it, and the
exchange profile above writes the wider kinds fresh in both directions. The
EQL/JSON profiles are described below.

## Value boundaries, query refusals and raw frames

Three profiles close the gaps the representative profiles left. The
[value contract](values-contract.md) defines `record-values-v1` in
`v1/record-values-v1.cases.json`: every kind at its edges, sealed and SQL nulls for the
fixed-width kinds, exact write conversions between widths, write
refusals between kinds, `undefined` on a typed field, frozen typed frames, and
the Go-only host conversions the host refuses before the engine. The
[query-refusal contract](query-refusals-contract.md) defines
`record-query-refusals-v1` in `v1/record-query-refusals-v1.cases.json`: one plan, every
scalar operator against every field capability that does not answer it,
the range shapes, other-kind values and nulls the contract lists, each refusal's
class and diagnostic, no key I/O, and the stage at which a typed Rust
query refuses the same query. The [raw-frame contract](raw-frames-contract.md)
defines `record-raw-frames-v1` in `v1/record-raw-frames-v1.cases.json`: stored batches as
transport bytes, so repeated keys and malformed leaves reach both decoders,
and the table of error classes (transport, leaf, shape, authenticated,
invalid declaration, unsupported host conversion). The runners are
`value_conformance`, `query_refusal_conformance` and `raw_frame_conformance`
in the Rust crate and `TestValueConformance`, `TestQueryRefusalConformance`
and `TestRawFrameConformance` in the Go module; `test:conformance` runs all
six.

## Single values

The [single-value contract](single-value-contract.md) defines
`single-value-v1` in `v1/single-value-v1.cases.json`, and the terms used here.
The profile encrypts one value as one ciphertext through the run-time
interface of the engine, and decrypts it again. Each case gives a value, the
kind declared for it, and a context. The cases cover:

- every scalar kind
- the exact conversions that a declared kind makes
- JSON documents
- the one stored form of a string and a document
- batches of single-value calls merged into one key request
- the refusals of an array, an object, a passthrough, a null, `undefined`,
  and a value of another kind

`v1/single-value-v1.expected.rust-native.json` freezes three things for each
case: the frame of the input, the plaintext that the leaf is sealed with, and
a ciphertext that every runner must open.

The native runner is `single_value_conformance` in the Rust crate.
`test:conformance` runs it. The runner also compares the run-time interface
with the typed interface. The Go runner is pending. The Go runner will be
written with the single-value calls of the Go SDK (issue #2010).

## `record-reads-v1` contract

The [read contract](read-contract.md) defines cases in `v1/record-reads-v1.cases.json` for
malformed stored records, authenticated read-type failures and context preflight.
The native runner observes retrieval stages. Go exercises the same cases through
an uninitialised guest and a configured cipher, plus the normal record adapter
for representable cases. The contract records the static-context combination
that the host refuses before calling the guest. The runners are `tests/read_conformance.rs` in the Rust
crate and `encrypt/read_conformance_test.go` in the Go module.

## `record-runtime-v1` contract

The [runtime contract](runtime-contract.md) defines cases in `v1/record-runtime-v1.cases.json`:
missing and explicit null values, SQL-null omission, sealed-null storage and
equality, typed batch round trips, write validation and lossless query conversions.
The runners are `packages/stack-encrypt/tests/runtime_conformance.rs` and
`languages/golang/encrypt/runtime_conformance_test.go`. Native Rust also checks
data-key call counts; Go host source validation preserves shared structured diagnostics.

## `record-declarations-v1` contract

The [declaration grammar](declaration-grammar.md) defines the engine's current
record-plan syntax, defaults, context rules, kind/index table and null policies.
`v1/record-declarations-v1.cases.json` contains cases, including malformed frames and all
22 kinds against five scalar indexes. The resolver is explicitly `none`; EQL
targets need their own profile.

The runners are `packages/stack-encrypt/tests/declarations.rs` and
`languages/golang/encrypt/declaration_conformance_test.go`. Both call the engine
without a cipher. Valid-frame declaration diagnostics agree exactly; malformed
frames document the different native-parser and WASI-boundary classifications.
Native Rust also checks normalization observations. Go's checker does not expose
the parsed plan, so it asserts acceptance and diagnostics against both release
and deterministic guests. Representable cases also exercise `Checker.Check`
through explicit host plan fixtures in `v1/record-declarations-v1.inputs.go.json`.

## `record-scalars-v1` contract

`v1/record-scalars-v1.cases.json` has a corpus format `version`, a semantic `profile`, a public
deterministic-provider `seed`, a record `context`, a `field`, an exact list of
`required_capabilities`, and uniquely identified `cases`. Unknown fields,
versions, profiles, capabilities and input types fail. Every case must run.

The profile fixes a one-field record with ciphertext (`c`) and equality (`eq`)
outputs. Its field context is the record context followed by the field name.
Each case declares the field's `kind` and a typed `input`. `input.text` is the
literal string value, canonical base-10 integer, `true`/`false`, bytes in hex,
a UUID, or empty text for null, as determined by `input.type`. Runners
construct real typed host values, preserving integer width. JSON numbers are
deliberately not used for values: future TypeScript runners must not pass
64-bit integers through Number.

A UUID is written in lowercase hex, in groups of 8, 4, 4, 4, and 12 digits,
with `-` between them.

An accepted case with a UUID input can also have
`spellings`: the same UUID in other letter cases. The Rust and Go runners
and the frame parity test refuse `spellings` on any other case. A runner whose language makes a UUID
from text reads each spelling. Each spelling must give the same UUID and the
same frozen frame. Go reads them with `vcvalue.ParseUUID`, Rust with the `uuid`
crate, and the TypeScript value bridge with `RcUuid.from`.

The engine itself never reads UUID text: a string is not a UUID, so a UUID
field refuses one.

The positive cases cover these values:

- the int32 and int64 bounds, and the uint64 maximum
- an integer above JavaScript's safe-integer limit
- Unicode text, and empty text
- an ordinary UUID, the nil UUID (all zeros), and the max UUID (all ones)

For each positive case:

1. The encoded typed frame must equal the frozen frame, including its type.
2. Record encryption and opening must preserve both value and type.
3. An equality query must produce one exact `eq` operand, encoded as `bytes`,
   without an EQL domain. Its bytes must equal the frozen equality term and
   the term stored with the record.
4. The frozen native owned-scalar ciphertext must open through the record
   path. Native Rust additionally opens it through the owned scalar API.
5. Fresh Go ciphertext must open in Rust through both paths. Ciphertext bytes
   themselves are not compared: encryption is randomized.
6. Opening with `wrong` appended to the record context (before the field name)
   must refuse key retrieval as forbidden.
   This expectation uses `stack_kms::DeterministicSource`, whose descriptor
   binding models ZeroKMS's refusal. It is distinct from an AEAD failure and
   does not imply every provider returns the same error shape.

Negative cases have `expected_error` and exercise the equality query only.
They require the exact engine diagnostic `code`, `reason`, and field name;
Go must also expose `ErrEncoding`. Native Rust verifies rejection occurs
before data-key generation or retrieval. Error prose is not contractual. The
negative cases query these values:

- a string or a bool against an integer field
- a string that spells a UUID, or the same sixteen bytes as a bytes value,
  against a UUID field
- a UUID against a bytes field or a string field
- a null, against an integer field and against a UUID field

A null is refused as `null_query`, and every other value as `field_type`.
The engine converts nothing to or from a UUID.

Boolean equality is not admitted by the current engine. Later profiles or
cases need to cover these: Boolean scalar encryption, nullable records, and
other numeric kinds. Bytes need accepted cases and frozen equality terms: the
one bytes field here only refuses a UUID. JSON, EQL targets, other operators,
declarations, cancellation, and provider failures also need later cases. The
full SQL behavior is not part of this initial profile.

Native Rust and Go run every case. A Rust build without the `uuid` feature
has no typed UUID. For a UUID case it checks the record path and the
equality term, and skips the owned scalar API and the spellings.

The TypeScript runner is pending. The TypeScript value bridge checks only
the frames. Its `tests/frames.cjs` reads the text and the spellings of each
UUID case from the corpus. It writes a frame from each one, and compares the
frame with the frozen one.

The `@cipherstash/recipher` addon cannot store a UUID yet. So no
TypeScript test encrypts these cases, queries them, or opens their frozen
ciphertexts. Pull request #1996 lets the addon store a UUID, and the
TypeScript runner of the whole profile waits on it.

## Artifacts and evolution

`v1/record-scalars-v1.expected.rust-native.json` is a frozen artifact set produced by the Rust owned scalar API.
It records `version`, `profile`, `producer`, and a case-ID map containing hex
`frame`, `ciphertext` and `equality` bytes. The map must contain exactly every
positive case; missing or extra cases fail. Every key and plaintext here is
public test material. The provider seed is not a production key mechanism.

The runners accept `STACK_CONFORMANCE_OUTPUT` to export fresh artifacts; Rust
accepts `STACK_CONFORMANCE_INPUT` to validate another producer. The task isolates
these variables and sets `STACK_CONFORMANCE_REQUIRED=1`, preventing a missing
Go test guest from turning conformance into a skipped test. Ordinary Go test
runs may skip this suite when the guest has not been built.

To intentionally create or update native artifacts:

```sh
STACK_CONFORMANCE_UPDATE=1 mise x --env test -- cargo nextest run --locked \
  -p stack-encrypt --all-features --test conformance
mise run test:conformance
```

`STACK_CONFORMANCE_UPDATE=1` keeps the frozen ciphertext of a case whose
frame and equality term have not changed, if that ciphertext still opens. So
adding a case adds one entry, and the diff does not rewrite the ciphertexts
of the other cases. A frozen ciphertext that no longer opens is replaced
with a fresh one. A previous file that is missing or does not parse keeps
nothing.

`STACK_CONFORMANCE_UPDATE=all` writes every artifact fresh, every ciphertext
included. Use it after a change to how a ciphertext is written.

`STACK_CONFORMANCE_OUTPUT` always gets the artifacts this run made, never a
kept ciphertext.

Review the case and artifact diff together. Never regenerate artifacts merely
to make a regression pass.

A case ID names one input and one operation. Today every reader of every
profile is in this repository. Until that changes, an engine change may change
what a case expects in place, for example from refused to accepted. It may
also rename or remove a case. The pull request that does so updates every
reader and lists each case it changed, renamed or removed.

Once code outside this repository reads a profile, its case IDs and
expectations are fixed. A change to them then needs a new profile.

The readers of a profile are the files in the table under [Files](#files), and
the [other readers](#other-readers) below it. To check that none is missed,
search the repository for the profile ID, such as
`git grep -l record-values-v1`. That also finds a test that copies part of a
case.

Corpus version 1 is a test format, not a production wire version.
Ciphertext/storage versions remain owned by their existing codecs.

Both runners currently share the Rust engine. This checks host value conversion,
native/WASI interoperability and regressions against frozen evidence; it cannot
detect every bug shared by both paths. Independent SQL oracles exist for the
EQL/JSON profiles; the Go rc.3 combination the API plan requires is not yet
run, and the rest of the release-version matrix waits on the compatibility
policy. Both have their place in the exchange report.
