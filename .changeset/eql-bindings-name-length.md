---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **`Identifier::for_column` refuses a table or column name longer than 63 bytes** (`stack-encrypt` feature, #2133). This is a breaking change to the crate. PostgreSQL cuts a longer name to 63 bytes, and gives no error. So two long names that begin with the same 63 bytes would be one column, but two different contexts.

- `for_column` returns the new `encryption::IdentifierError` in place of `stack_encrypt::EmptyError`. Its variants say which name is refused, and why: `EmptyTable`, `EmptyColumn`, `TableTooLong`, and `ColumnTooLong`. The length is counted in bytes of UTF-8, not in characters.
- `Identifier::MAX_NAME_BYTES` is the limit, 63.
- A label whose table or column is longer than 63 bytes names no column. `TargetError::Context` and `QueryLabelError::NotAColumn` refuse it. Their messages now end `each at most 63 bytes`.
- On the data path, `stack-encrypt`'s `TargetError::Column` gives the same rule as its reason: `an EQL column is a two-segment label, table and column, each at most 63 bytes`.
- A record field whose scope or name is longer than 63 bytes gives no column either.

The stored format, the SQL bundle, and the TypeScript types do not change.
