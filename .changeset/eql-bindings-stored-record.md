---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **an EQL type is the type of a field of a stored record** (`stack-encrypt` feature). Why: an application stores the encrypted form of one plaintext struct as one record, with an EQL type for each column. A struct with `#[stash(record = User, path = "users")]` can have a field such as `email: TextEq`. The value stores the table `users` and the column `email` in `i`. `OutputError` converts into `TranscodeError`, the error of every stored record.

The SQL bundle and the TypeScript types do not change.
