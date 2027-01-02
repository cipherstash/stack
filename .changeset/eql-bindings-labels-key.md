---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a stored EQL v4 value has the optional key `l`** (`stack-encrypt` feature, #2196). This is a breaking change to the crate. `l` has the labels of the declaration of the value, other than its path, such as the tenant of a labelled partition. Its type is the new `v4::Labels`.

- Each label is the value of the label in plain JSON, under its key. The tenant 42 is `"l":{"tenant_id":42}`. Bytes are text in base64. An integer of 128 bits is text of its decimal digits.
- `Labels::with_label` writes a label. `Labels::label` reads one back as the type that the caller names. JSON of another type is refused. So is a number out of the range of the type. A stored value reads back only in the form that it is written in. So the text `"042"` or `"+42"` is refused for an integer of 128 bits.
- Each of the 50 stored types of EQL v4 has the field `l`, last. Code that builds one of these types field by field needs `l: Labels::default()`.
- A value with no label but its path leaves `l` out, so its JSON does not change. An empty object reads as no labels. JSON with a `null` label in `l` is refused. So is JSON with a key that is in `l` twice.
- `l` is optional in the JSON Schema of each stored type, and in its ts-rs type: `l?: Labels`.
- The older target writes no `l`. The query types, the types of EQL v3, and the JSON tree types other than the stored document have no `l`.

The SQL bundle and the TypeScript types of this package do not change.
