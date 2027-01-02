---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration builds the stored document of a JSON column, and opens it** (`stack-encrypt` feature).

- `output.transcode::<JsonTreeDocument>()` builds `public.eql_v4_json_search` from the typed output of `json_tree().of::<T>()`. `i` is the labelled path: the table, then the column. `h`, `sv`, and `q` are the stored tree.
- `JsonTreeDocument` has the optional key `l`, with each label of the declaration other than its path, such as the tenant of a labelled partition. A document with no label leaves `l` out, so its JSON does not change. This is a breaking change to the crate: code that builds a `JsonTreeDocument` field by field needs `l: Labels::default()`.
- `stored.into_output()` gives the output back, for `decrypt_typed`. A document of another column is refused before any key request. The declaration and the older target each open the document of the other.

The SQL check of `public.eql_v4_json_search` accepts the key `l`, in the EQL v4 bundle only. No SQL function reads `l`. The EQL v3 bundle does not change. The TypeScript types of this package do not change.
