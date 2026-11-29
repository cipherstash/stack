# One-field profile

`record-fields-v1` is the conformance profile for one field of a record,
encrypted and decrypted alone. The profile describes the cases in
`v1/record-fields-v1.cases.json`. The profile is an experimental test
contract.

An application often changes one field of a row, such as a user's email. It
encrypts the new value under the field's declaration, and stores the result
in the field's column. The result must be what a whole row stores for that
field. So a field encrypted alone must decrypt as part of a whole row, and a
field of a whole row must decrypt alone.

## Terms

- A plan is the declaration of a record: its fields, and how to encrypt each
  one. The [declaration grammar](declaration-grammar.md) describes it.
- A field's node is the map of the field's outputs, under the field's name
  in a stored row. `c` is the ciphertext. Each index term is under its index
  key, such as `eq`.
- A frame is one value written as bytes, in the format that the engine reads.
- A descriptor is the text form of the context that a data key is requested
  under.
- A refusal is an error that the engine returns for an input it does not
  accept.

## Runners

The Rust runner is `packages/stack-encrypt/tests/field_conformance.rs`. The
runner calls `Plan::one_field` and the `Planned` calls of
`stack_encrypt::dynamic`. The Go runner is pending, because the Go SDK has
no call for one field yet. The Python and TypeScript runners are pending too.
A missing runner is not a passing result.

## Cases

The file has four parts:

- `seed`: the public seed of the deterministic key provider
- `plans`: the plans that the cases use
- `rows`: a base row for each plan
- `cases`: the list of cases

Each plan is written in the declaration grammar. Each value is in the
`{type, text}` form that the [value profile](values-contract.md#cases)
defines.

Each case has these keys:

| Key | Meaning |
|---|---|
| `id` | The name of the case |
| `plan` | The name of the plan in `plans` |
| `field` | The name of the field |
| `input` | The value to encrypt. A refusal at the `plan` stage has none, and so has a decrypt of no node. |
| `stored` | The value that the field holds once the input is read as its type, where it differs from the input |
| `call` | The context that the call passes: a `scope`, a `bind`, or both. Each is in the `{type, text}` form. A refused case has none. |
| `expected_error` | For a refused case, the `stage` at which it is refused and the `reason` |

A case with no `expected_error` is positive. A runner does these things for
each positive case:

1. Encrypt the input alone, under the field of the plan. When the case has
   a `call`, pass its scope and binding as the call's context.
2. Encrypt the plan's base row with the field set to the input, under the
   same context.
3. Check that both have a node, or that neither has one. A null of a field
   with `"null": "sql"` has no node.
4. Check that the two nodes have the same outputs, and that each term is the
   same bytes. A ciphertext is not compared, because each one is sealed
   under a nonce of its own.
5. Check that the data keys of the field alone are requested under
   descriptors that the whole row also requests.
6. Decrypt the node alone, the whole row's node alone, and the frozen node.
   Each one must open to `stored`, or to the input when the case has no
   `stored`. Then put each node in the whole row in place of the row's own,
   and decrypt the row. The field must open to the same value. Each decrypt
   passes the case's `call`. A field that has only index terms has nothing
   to decrypt, so this step is left out for it.
7. When the case has a `call`, decrypt each node alone with no context. The
   decrypt must fail.

A refused case names one of three stages:

- `plan`: the runner asks the plan for the field alone, and the engine
  refuses it.
- `encrypt`: the runner encrypts the input alone, and the engine refuses it.
- `decrypt`: the runner encrypts the input alone and decrypts the node. With
  no input, the runner decrypts no node. The engine refuses the decrypt.

Every refusal must name the field. The refusal must have the case's reason.
The refusal must come before the refused step requests any data key. The
refusal's message must not contain the input.

The cases cover:

- a string with an equality index, and with a match index
- an integer with the `ore` index, and an integer with the `ope` index
- a conversion of an integer to the field's wider type
- a ciphertext with no declared type
- a field with an index and no ciphertext
- a null and a value of a field with `"null": "sealed"`, and of a field with
  `"null": "sql"`
- a plan with a scope in each field's context and a binding of its own
- a call that passes a scope, a binding, or both
- a call with a scope and a binding, on a plan with its own scope and
  binding
- these refusals:
  - a name that the plan does not declare
  - a passthrough field
  - a plan that takes its context from a field of each record
  - a value of another type
  - a null where the field takes none
  - the decrypt of a field with no ciphertext
  - no node, for a field that does not store a null as SQL `NULL`

A field that names an EQL type is not in this profile, because the profile
runs with no resolver. The Rust tests in `packages/stack-encrypt/tests/one_field.rs`
cover it.

## Artifacts

The Rust runner writes `v1/record-fields-v1.expected.rust-native.json`. The
file has one entry for each positive case:

- `frame`: the frame of the input, in hex
- `descriptors`: the descriptor of each data key that the field alone
  requests, in order
- `node`: the field's node, as a map of each output key to its bytes in hex.
  The bytes of the ciphertext are under `c`. The bytes of each term are under
  its index key. The node is `null` when the field has no node.

A runner checks that the frame, the descriptors, and the terms of each case
are the frozen ones. The frozen node must have the outputs of the fresh
node. A runner works out from the plan whether the field decrypts, and not
from the frozen node. The runner also checks that the frozen node opens.

To create or update the file on purpose:

```sh
STACK_ENCRYPT_UPDATE_FIXTURES=1 mise x --env test -- cargo nextest run --locked \
  -p stack-encrypt --all-features --test field_conformance
```

Review the change to the cases and to the file together. Do not update the
file only to make a failing test pass.
