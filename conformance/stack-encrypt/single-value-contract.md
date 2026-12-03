# Single-value profile

`single-value-v1` is the conformance profile for one value encrypted as one
ciphertext. The profile describes the cases in
`v1/single-value-v1.cases.json`. The cases run through the run-time interface
of the engine, `stack_encrypt::dynamic::value`. The profile is an experimental
test contract.

The run-time interface takes a value as a frame, with a declared kind. The
typed Rust interface must decrypt the result. The run-time interface must
decrypt a ciphertext that the typed Rust interface made. So every language
can decrypt a value that one language encrypted.

## Terms

- A frame is one value written as bytes, in the format that the engine reads.
- A kind is the name of what a value is, such as `string` or `uint64`. The
  declared kind is the kind that the caller says the value has.
- A leaf is the encrypted form of one scalar or of one null. A ciphertext of
  one value contains one leaf.
- A typed null is a null that names the type of the value it stands for. A
  plain null names no type.
- A kind has a fixed width when every value of it seals to a leaf of one
  length: `bool`, a number, `decimal`, `date`, `timestamp`, and `uuid`.
  `string`, `bytes`, and `json` have no fixed width.
- To seal a value is to encrypt and authenticate it. To open a ciphertext is
  to decrypt it and check it.
- A passthrough is a value that a record stores without encrypting it.
- A refusal is an error that the engine returns for a value it does not
  accept.
- The typed interface is the Rust API for a value of a Rust type:
  `keyset.encrypt` and `keyset.decrypt`.

## Runners

The Rust runner is `packages/stack-encrypt/tests/single_value_conformance.rs`.
The Go runner is pending. The Go runner will be written with the single-value
calls of the Go SDK (issue #2010). The Python and TypeScript runners are
pending too. A missing runner is not a passing result.

## Cases

The file has three parts: a public `seed` for the deterministic key provider,
a list of `cases`, and a list of `batches`. Each case has these keys:

| Key | Meaning |
|---|---|
| `id` | The name of the case |
| `kind` | The name of the declared kind, or empty for no declared kind |
| `context` | The parts of the context, or an empty list for the empty context |
| `input` | The value, in the `{type, text}` form that the [value profile](values-contract.md#cases) defines |
| `stored` | The value in the ciphertext, where it differs from the input |
| `opens_as` | Kinds that the ciphertext must open as, other than the declared kind. Each entry has the `value` that the ciphertext opens to. |
| `refused_as` | Kinds that the ciphertext must not open as |
| `expected_error` | For a refused case, the `code`, the `reason`, and the `found` kind of the refusal |

A context of two parts is a pair. For example, `["conformance", "value"]` is
the Rust context `("conformance", "value")`. For an empty list, a runner calls
the form with no context. For any other list, a runner calls the form with a
context.

This profile adds three input types to those of the value profile:

| `type` | `text` |
|---|---|
| `uuid` | The UUID in lowercase hex, in groups of 8, 4, 4, 4, and 12 digits |
| `typed_null` | The name of a kind of fixed width other than `bool`. The value is a typed null of that kind. |
| `shape` | The name of a value that `{type, text}` cannot spell. The next table lists the names. |

| Shape | The value |
|---|---|
| `array` | The array of the two strings `a` and `b` |
| `empty_array` | The array with no elements |
| `object` | The object with one member, `a`, the `uint32` 1 |
| `passthrough` | A passthrough of the string `clear` |
| `typed_null` | A typed null of `int64` |

Some host languages cannot build every shape. A runner in such a language
sends the frame that the artifact file records for the case.

## Artifacts

The Rust runner writes `v1/single-value-v1.expected.rust-native.json`. The
file has one entry for each case:

- `frame`: the frame of the input, in hex. Every case has one.
- `leaf`: the plaintext that the leaf of the ciphertext is sealed with, in
  hex. That plaintext is the type tag of the leaf and its payload. Only an
  accepted case has one.
- `ciphertext`: a ciphertext of the value, in hex. Only an accepted case has
  one.

The typed Rust interface made each `ciphertext` where a Rust type spells the
stored value. No Rust type spells a lone `uint8`, so the run-time interface
made the ciphertext of that case.

A runner never compares whole ciphertexts. Each sealed leaf has a random
AES-GCM nonce, so two ciphertexts of one value differ. A runner compares the
parts of a ciphertext that the nonce does not change:

- the keyset
- the IV and tag of the data key
- the length of the ciphertext
- the plaintext of the leaf

The deterministic provider derives a data key from the seed, the context, and
a counter. So a runner makes a new provider for each ciphertext it compares.

Regenerate the artifacts deliberately, with `STACK_ENCRYPT_UPDATE_FIXTURES=1`
and the native runner. Review the diff of the cases and the diff of the
artifacts together.

An update keeps the frozen ciphertext of a case whose frame and leaf have not
changed. The update checks that ciphertext as any run does. So a ciphertext
stays frozen from one update to the next, and the diff shows only the cases
that changed.

## Required behavior

### An accepted case

A case with no `expected_error` is an accepted case. For each one:

1. The frame of the input equals the frozen `frame`.
2. The run-time encrypt accepts the value with the declared kind and the
   context. The plaintext of the leaf that it seals equals the frozen `leaf`.
3. The new ciphertext and the frozen `ciphertext` agree in every part that
   the nonce does not change.
4. Each of the two ciphertexts opens under the same context, with no declared
   kind. The result is `stored`, or the input where the case has no `stored`.
5. Each of the two ciphertexts opens under the same context, with the
   declared kind, to the same value. With the kind `json`, the result is the
   stored JSON text as a bytes value.
6. Each ciphertext opens as each kind in `opens_as`, to the `value` of that
   entry.
7. Each ciphertext is refused when it is opened as a kind in `refused_as`.
   The code of the refusal is `stack_encrypt::opened_type`. The `expected`
   field of the refusal is the name of the kind. The refusal never says what
   the value opened as.
8. Each ciphertext is refused under the context `["conformance", "wrong"]`.
   The deterministic provider refuses the key request as forbidden, as
   ZeroKMS does. Other providers can report a wrong context differently.

Native Rust also checks two things. The typed interface seals the same parts
for the stored value. The typed decrypt opens both ciphertexts.

For a null, the typed value is `None::<T>`. `T` is the Rust type of the declared kind.
With no declared kind, `T` is the Rust type of the kind that the typed null
names. The typed decrypt opens
both ciphertexts as `None`.

### Conversions

A case with `stored` is a conversion. The engine seals a number of another
width or kind as the value of the declared kind, when the conversion is exact.
The conversion rules are the ones that a typed field of a record uses. The
engine seals a document with the kind `json` as its compact JSON text.

### Strings and JSON documents

`json` is a declared kind and not a stored kind. A `string` and a document
have one stored form: text. So a check of the stored kind cannot distinguish
them. Three groups of cases pin the consequences:

- `json-given-string`: a sealed document opens as `string`, to the JSON text
  that was sealed.
- `string-json-number-text` and `string-json-spaced-text`: a sealed string
  whose text is a JSON document opens as `json`. Decrypt as `json` checks that
  the text parses. Decrypt then returns the document as the engine writes it,
  as a bytes value. So `{ "b" : [ 1 , null ], "a" : true }` comes back as
  `{"a":true,"b":[1,null]}`.
- `string-not-json-text`: a sealed string whose text is not a JSON document is
  refused as `json`.

### Nulls

The engine seals a null only when the null has a kind of fixed width. The
engine pads the null to the length of a value of that kind, as a record
field with `"null": "sealed"` does. So the length of a ciphertext does not
show whether a value is present.

The `leaf` of a null case is a typed null of the kind. For `bool`, the leaf
is the plain null. The plain null is as long as a boolean.

The accepted null cases cover three forms:

- `null-<kind>`: a plain null with a declared kind of fixed width, for every
  such kind. A binding with no types of its own uses this form. It passes
  the null with the kind of the column.
- `typed-null-no-kind` and `typed-null-of-<kind>`: a typed null with no
  declared kind, for every kind of fixed width other than `bool`. The null
  is sealed as a null of the kind that it names.
- `typed-null-int64` and `typed-null-of-date-declared-int64`: a typed null
  with a declared kind. The null is sealed as the null of the declared kind,
  whatever type it names.

Every null case has the plain null as `stored`. A null opens as the null
frame with any declared kind that a ciphertext can hold, or with none. A
decrypted frame does not record the type of a typed null. `null-int64` pins
both rules: it opens as `string`, and it is refused as `array` and as
`object`.

### A refused case

A case with `expected_error` is a refused case. The run-time encrypt refuses
the value before any key request, with the diagnostic `code`, `reason`, and
`found` of the case. The code of every such refusal is
`stack_encrypt::dynamic_value`. A single value has its own refusal, with no
record, plan, or field in it.

`found` is the kind of the value to encrypt, as the payload field `found`
names it. Every refusal of a single value names that kind. The name is a
kind name such as `array`, `string`, or `int64`, or one of `null`,
`undefined`, `passthrough`, and `unknown`. The kind is the kind of the
input. A refusal never names the kind of a decrypted value.

The cases cover these values:

- An array, an object, and a passthrough. Each is tested with no declared
  kind and with one. The reason is `not_a_scalar`. `found` is `array`,
  `object`, or `passthrough`.
- A plain null with no declared kind (`null-no-kind`). Its width is not
  known. The reason is `untyped_null`. `found` is `null`.
- A null with a declared kind of no fixed width: `null-string`,
  `null-bytes`, `null-json`, `null-array`, `null-object`, and the typed null
  `typed-null-string`. No padding hides the absence of such a value. The
  reason is `null_has_no_fixed_width`. `found` is `null`.
- JavaScript's `undefined`, with a declared kind and with none. The reason is
  `not_a_scalar`. `found` is `undefined`.
- A value of another kind that does not convert exactly. The reason is
  `field_type`. `found` is the kind of the input.
- Text that is not a JSON document, with the kind `json`. The reason is
  `json_syntax`, `json_duplicate_key`, or `json_integer_range`. `found` is
  `string` or `bytes`.

A runner checks all three of `code`, `reason`, and `found`. `reason` says
which rule the value breaks, and `found` says what the value is.

The engine refuses `undefined` with any declared kind. An `undefined` value is
most often a misspelt property name. No typed call could read it back.

A host language with no `undefined` has two options for those cases. The
runner can send the frame that the artifact file records. Or the runner can
check that the cases are well formed, and skip them.

## Batches

The run-time interface has no batch call. To encrypt many values, a binding
makes one single-value call for each value. The binding then merges the
pending calls into one key request. In Rust, `Pending::all` merges the calls.
A binding decrypts many ciphertexts the same way.

Each call has its own declared kind, so one batch can contain values of
different kinds. Each entry of `batches` has three keys:

- `inputs`: a list of values
- `kinds`: the declared kind for each input, or empty for none
- `context`: one context for all the inputs

A runner seals and opens each entry as a binding does:

- An accepted batch seals in one key request and opens in one key request.
  The values come back in the order of the inputs. The expected values are
  `stored` where the batch has one, and the inputs otherwise.
- An empty batch makes no key request.
- In a batch with `expected_error`, the single-value call refuses one of the
  values with that `code`, `reason`, and `found`. The batch then makes no
  key request.

`batch-with-declared-nulls` seals nulls of three kinds beside a string in
one key request. `batch-with-null` and `batch-with-a-text-null` are refused
for a null with no declared kind and for a null of `string`.

The counts of key requests are native observations: the Rust runner counts
them on its key source.

## Scope and remaining work

The profile covers every scalar kind and the null of every kind of fixed
width. It also covers the exact conversions, JSON documents, and the
refusals of the run-time encrypt. The profile does not cover these:

- A scalar of a logical type that the engine does not define. The
  `{type, text}` form cannot spell one. With no declared kind, the engine
  seals such a scalar as it arrived.
  `packages/stack-encrypt/tests/single_value.rs` tests that natively.
- Decrypt limited to one keyset.
  `packages/stack-encrypt/tests/single_value.rs` tests that natively.
- New ciphertexts exchanged between languages. That needs a second runner.
