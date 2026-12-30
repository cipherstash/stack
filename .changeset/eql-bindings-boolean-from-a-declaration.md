---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration builds an EQL `Boolean`, and opens it** (`stack-encrypt` feature). Why: an application can move a boolean column from the older target to a declaration. Each one opens the values of the other when the declaration states only the labelled path of the column.

`Boolean` gets the typed half of the `stack-encrypt` derives, as the number and text types do. The declaration of a `Boolean` is `ciphertext().of::<bool>()` or `of::<Option<bool>>()`, with no index. When `transcode` builds it, the compiler checks that the output is of a `bool`.

The SQL bundle and the TypeScript types do not change.
