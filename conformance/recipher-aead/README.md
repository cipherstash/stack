# Value conformance corpus

`value-conformance.json` contains the shared vectors that three codecs
check: Rust, Node, and the Go frame codec in
`languages/golang/encrypt/frame`.

Payload bytes are frozen by
`recipher-aead`'s scalar tag table and leaf codec ([`recipher-aead`'s ADR 0001](../../packages/recipher-aead/docs/adr/0001-describe-plaintext-once-and-consume-it-with-sinks.md)
section 3):
fixed-width integers and float bits are little-endian, dates count days from
CE, timestamps carry seconds plus nanoseconds, decimals retain their flags and
96-bit coefficient, and a logical type with no tag of its own travels in the
`0xF3` envelope (id, one-byte parameter, physical scalar).

## Formatting

The file is Biome-formatted. The formatter may change its layout, never its
parsed content. Every reader parses it as JSON, so the layout fails no test.
After editing it, run `pnpm run code:fix` before committing.

## Sections

| Section                | Rust | Node | Go  | What it pins                                                           |
| ---------------------- | ---- | ---- | --- | ---------------------------------------------------------------------- |
| `vectors`              | yes  | yes  | yes | A valid value: decodes to the host value, encodes back to the bytes    |
| `normalized`           | yes  | yes  | yes | A valid value that reads back as a different canonical value           |
| `malformed`            | yes  | yes  | yes | Bytes every decoder must refuse                                        |
| `ciphertext_vectors`   | yes  | yes  | yes | Ciphertext transport bytes the codec reads and writes back as they are |
| `ciphertext_malformed` | yes  | yes  | yes | Ciphertext transport bytes the codec must refuse                       |
| `leaf_type_aad`        | yes  | no   | no  | The `LeafTypeAad` context bytes for a (base, kind, logical) triple     |

Node's reader of ciphertext transport bytes is the TypeScript in
`languages/typescript/packages/recipher-js/src/tree.ts`. It does not decode
a passthrough node's frame, so it skips the `ciphertext_malformed` rows
marked `inside_passthrough`. Neither binding exposes `LeafTypeAad`, so that
section is asserted where the code is. A new section is consumed by every
language that has the code it describes; the table above is the record of
who asserts what, so keep it current.

## Fields

Every row has a `name`. A row that follows an ADR 0001 rule states it in a
`rule` field, so a failing vector says which rule it pins. "ADR 0001" in a
`rule` means `recipher-aead`'s ADR 0001, not Stack Encrypt's.

`vectors`: `kind`, `value` and the hexadecimal `transport` bytes. Integer and
decimal values are strings to avoid JSON number rounding. Bytes are
hexadecimal. A timestamp row may carry a `unit` (`seconds`, `millis`,
`micros`; nanoseconds is the shorthand tag); `js_date` selects a native
JavaScript Date, and other timestamps keep their nanoseconds in a wrapper,
spelled RFC 3339. Dates and timestamps cover jiff's range, years -9999 to
9999, in every binding, and a negative year is a sign and six digits
(`-000005-03-01`), as jiff and JavaScript write it. An `unknown` kind
carries `{id, param, kind, value}` for the envelope's physical scalar.

`normalized`: as `vectors`, plus `reencode` (the canonical bytes every
language writes back) and `reencode_value` (the host value it reads as).

`ciphertext_vectors`: `transport` bytes of a ciphertext tree, each with
its leaves, passthroughs, terms and labels. Map keys are in sorted order, so every
language writes the same bytes back.

`ciphertext_malformed`: `transport` bytes of a ciphertext tree. A row
whose fault is inside the frame of a passthrough node has
`"inside_passthrough": true`. A reader finds that fault only when it
decodes the frame. Every other row is refused from the tree's own bytes.

Every reader of `ciphertext_vectors` also refuses each vector cut short:
any run of bytes from its start that stops before its last byte.

`leaf_type_aad`: `base`, `kind` (the physical kind), an optional `logical`
`{id, param}`, and the `context` bytes; its `rule` spells out the encoding so
another language can build the bytes from the corpus alone.

## Host projections

Rust re-encodes every valid vector byte for byte. A host language whose
value model cannot hold a vector as it is says so in an explicit field rather
than skipping the row:

- `js_reencode`: Node has two projections. A Float32 becomes a Number and
  re-encodes as Float64. A timestamp that is a whole number of milliseconds
  is read as a `Date`, and re-encodes as the `Timestamp(Millis)` envelope. A
  finer timestamp is read as an `RcTimestamp`, and re-encodes in the
  nanosecond shorthand. As for Go, the timestamp projection is safe for two
  reasons. `LeafTypeAad` binds the kind and the logical id, but not the
  unit. The equality terms put every unit in one timestamp domain.
- `go_reencode`: Go has two projections. `undefined` becomes nil and
  re-encodes as null. A timestamp in the envelope (seconds, milliseconds or
  microseconds) is read as a `time.Time` and re-encodes in the nanosecond
  shorthand, which is safe because `LeafTypeAad` binds the kind and the
  logical id but not the unit, and the equality terms put every unit in one
  timestamp domain.
- `js: "refused"`: Node has no value for this row and refuses it. Today that
  is the `unknown-logical` envelope, a Node limitation tracked in #446, not a
  rule of the format; Rust and Go read and re-encode it unchanged.

New vectors state any additional projection the same way.

## How each language checks a vector

Rust, Go and Node each build the expected host value from `kind` and `value`
without their transport decoder, then check both directions: decoding the
bytes gives that value, and encoding that value gives the bytes. A bug that
decodes and encodes symmetrically wrong therefore still fails. Adding a kind
means teaching each language's `expected` helper to build it. The Go fuzz
targets take their seeds from `vectors`, `malformed`, `normalized`, and
`ciphertext_malformed`. Every row is therefore also a starting input for
fuzzing the Go decoders.

These are the scalar/value-level vectors needed by #375 and #414. The wider
#332 cross-language ciphertext, guest-object and SDK corpus remains separate
work.
