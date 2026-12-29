---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration builds an EQL number, date, or timestamp type, and opens it** (`stack-encrypt` feature). Why: an application can move these columns from the older target to declarations. Each one opens the values of the other when the declaration states only the labelled path of the column. With a partition or a bind, the older target does not open the values of the declaration.

The types of `smallint`, `integer`, `bigint`, `real`, `double`, `numeric`, `date`, and `timestamp` get the typed half of the `stack-encrypt` derives, as the text types do. When `transcode` builds one, the compiler checks the plaintext of the output, such as `of::<i32>()` for an `IntegerEq`. A field of a record read by the visitor of a type, such as `IntegerEqVisitor`, has no such check, as the crate's CHANGELOG explains.

The SQL bundle and the TypeScript types do not change.
