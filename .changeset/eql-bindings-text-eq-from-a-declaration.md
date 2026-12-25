---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a `TextEq` is built from the outputs of a declaration** (`stack-encrypt` feature). A declaration of Stack Encrypt with an equality index, and a path of two labelled segments, returns `c`, `path`, and `eq`. `outputs.transcode::<TextEq>()` builds the `TextEq` from them.

- `TextEq` implements `stack_encrypt::sealed::Transcode`. Its visitor is the new `encryption::TextEqVisitor`.
- `i` is the label of the path: the table, then the column. The caller does not give them.
- For one keyset, value, and column, `v`, `i`, and `hm` are the same as from the older target. The JSON has the same keys in the same order.
- Each label other than the path is stored in the new key `l`, such as the label of a partition or a bind. A node under another key that is not a label is skipped, such as the term of another index.
- Outputs that lack `c`, `path`, or `eq`, or that have one of them twice, are refused with `Error::UnsupportedShape`. A node of the wrong kind is refused the same way. So is a path that is not two segments. A table or a column that `Identifier::for_column` refuses gives its `IdentifierError` in `Error::Other`.
- The visitor of an `Hmac256` reads a term node too. A term that is not 32 bytes is refused with a `TermBytesError` in `Error::Other`.

**A stored EQL v4 value has the optional key `l`.** This is a breaking change to the crate. `l` has the labels of the declaration of the value, other than its path. Its type is the new `v4::Labels`.

- Each of the 50 stored types of EQL v4 has the field `l`, last. Code that builds one of these types field by field needs `l: Labels::default()`.
- In JSON, `l` is an object: each key of a label, then the frame of its value in base64. A value with no label but its path leaves `l` out, so its JSON does not change. An empty object reads as no labels.
- JSON with text in `l` that is not base64 is refused. So is JSON with a key that is in `l` twice.
- The older target writes no `l`. The query types, the types of EQL v3, and the JSON tree types have no `l`.

The SQL bundle and the TypeScript types do not change.
