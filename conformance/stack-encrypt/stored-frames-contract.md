# Stored-frame profile

`record-stored-frames-v1` is the conformance profile for a stored record
moved across a binding as a frame. The cases are in
`v1/record-stored-frames-v1.cases.json`. The profile is an experimental test
contract.

A binding gets a stored record from `record::encrypt` and gives one to
`record::decrypt`. It moves the record to its language and back as a frame,
with `record::stored_frame` and `record::read_stored`. The cases fix the
form of that frame, so every binding builds and reads the same values.

## Terms

- A frame is one value written as bytes, in the format that the engine reads.
- A stored record is what `record::encrypt` returns. It has one entry for
  each field. Each field has one entry for each output.
- An output is one of these:
  - `c`, the sealed value
  - an index term, such as `eq`
  - `passthrough`, a field's value stored without encryption
  - `eql`, the value of a field that names an EQL type
- A sealed value is the encrypted form of one scalar. Its bytes are stable.
- A marker is the sealed value that stands for an empty list or an empty
  map under `c`.
- A refusal is an error that the engine returns for a frame it does not
  accept.

## Runners

The Rust runner is `packages/stack-encrypt/tests/stored_frame_conformance.rs`.
The Go runner is pending: the Go guest does not use the frame form yet. The
Python and TypeScript runners are pending too. A missing runner is not a
passing result.

## Cases

Each case has these keys:

| Key | Meaning |
|---|---|
| `id` | The name of the case |
| `plan` | The plan, in the [declaration grammar](declaration-grammar.md) |
| `batch` | Whether the rows are a batch. Without a batch, `rows` has one row. |
| `rows` | The rows to encrypt, as values |
| `frame` | The frame form that the stored record must have |
| `mutation` | A change to the frame before it is read back |
| `opened` | The rows that the frame, read back, decrypts to |
| `expected_error` | The `code` and the payload `fields` of the refusal that reading the frame back gives |

A case has `opened` or `expected_error`, never both.

### Values

`rows` and `opened` write a value in one of these ways:

| Form | The value |
|---|---|
| `{"type": ..., "text": ...}` | A scalar, as the [value profile](values-contract.md#cases) defines it |
| an array of values | A list |
| `{"$object": {...}}` | A map of values |
| `null` | A null |

A row leaves out a field that it does not have.

### Frame nodes

`frame` and the `value` of a mutation write a node of the frame in one of
these ways:

| Form | The node |
|---|---|
| `"$sealed"` | The bytes of a sealed value |
| `"$bytes"` | Any bytes, such as a term or an EQL value. `frame` only. |
| `{"$value": <value>}` | The frame of a value, such as a passthrough field's value |
| `{"$hex": "..."}` | These bytes |
| `{"$passthrough": <node>}` | A passthrough node of the frame, around another node. Mutations only. |
| other text | That text |
| `null` | A null |
| an array | An array of nodes |
| another object | An object of nodes |

In a mutation, `"$sealed"` is the bytes of the first sealed value in the
frame that the runner wrote.

Objects compare by key. The order of the keys in the corpus file is not
significant. The order of a frame's keys is the engine's. The runner does
not check it.

### Mutations

A mutation has a `path`, an `op`, and, for `set`, a `value`. Each step of
the path is a key of an object, or a position in an array, counted from 0.

- `set` puts `value` at the path. It adds the key when the object has none.
- `remove` takes the key at the path out of its object.
- An empty path sets the whole frame.

## Required behavior

For each case, the runner does this:

1. It reads the plan, and encrypts the rows, as one row or as a batch.
2. It writes the stored record as a frame. Where the case has `frame`, the
   frame has that form.
3. It applies the mutation, where the case has one.
4. It reads the frame back.
5. For a case with `expected_error`, reading back is refused with the
   `code`, and with a payload equal to `fields`.
6. For a case with `opened`, reading back succeeds. With no mutation, the
   record read back writes the same frame again. The record decrypts to the
   `opened` rows.

The cases cover these things:

- Every output kind: a sealed value, each index term, an index term alone,
  and a passthrough field.
- A passthrough field of each value kind.
- A batch, and an empty batch.
- A field with `"null": "sql"` and no value. It has no entry.
- A field with `"null": "sealed"` and no value. It is sealed.
- A `"null": "sql"` field that the frame leaves out, or gives as null. It
  decrypts as a null.
- Index terms left out of the frame. `decrypt` does not read them.
- A list and a map under `c`, nested, and the markers of an empty list and
  an empty map.
- The refusals, listed in the next table.

| Refusal | Reason |
|---|---|
| A frame that is not an object, or not an array of objects | `not_an_object` |
| A field the plan does not name | `unknown_field` |
| A field that is not an object of outputs | `outputs_not_map` |
| A null for a field without `"null": "sql"` | `outputs_not_map` |
| An output the field does not declare | `undeclared_output` |
| A passthrough under `c`, or inside it | `passthrough` |
| A node under `c` that is not sealed, or a wrong marker | `not_sealed` |
| A term that is not bytes | `not_passthrough` |
| A refusal in a batch | the refusal's reason, with the row |

## Refusals

The code of each refusal is `stack_encrypt::dynamic_record`. The payload has
these fields, where they apply:

| Field | Meaning |
|---|---|
| `reason` | What was wrong, such as `undeclared_output` or `not_sealed` |
| `field` | The field at fault |
| `output` | The output at fault, such as `c` or `eq` |
| `row` | The row of a batch, counted from 0 |
| `found` | The kind of a frame, or a row, that is not an object |

No refusal contains a value.

## Scope and remaining work

The profile does not cover these:

- A stored record that the engine itself could not write as a frame. A
  binding never builds a stored record. It only gets one from `encrypt`.
  `packages/stack-encrypt/src/dynamic/record/stored/tests/mod.rs` tests those
  refusals natively.
- A field that names an EQL type. The EQL profile covers EQL values, and
  the native tests cover their frame form.
- One field's node alone (`stored_field_frame` and `read_stored_field`).
  The native tests cover it.
- Frames exchanged between languages. That needs a second runner.
