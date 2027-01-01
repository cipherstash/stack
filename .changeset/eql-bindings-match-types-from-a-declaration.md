---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration builds an EQL `TextMatch`, `TextSearch`, and `TextSearchOre`, and opens each one** (`stack-encrypt` feature). Why: an application can move a column with a match term from the older target to a declaration. Each one opens the values of the other when the declaration states only the labelled path of the column.

The three types get the typed half of the `stack-encrypt` derives, as the other text types do. `BloomFilter` stores the match terms of `matching().under::<EqlMatch>()` in `bf`. The type of those terms names the options of EQL, so the visitor refuses the terms of a match index under other options. A null has no match terms, so the three types are built only from a declaration of a `String`.

`into_output` refuses a `bf` with a position outside the filter of EQL. The error is `OutputError::TermNotRead`. `OutputError` has the new variant `TermNotWritten`. A stored type does not return it.

The SQL bundle and the TypeScript types do not change.
