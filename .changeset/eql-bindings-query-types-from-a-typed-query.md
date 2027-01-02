---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **the EQL v4 query types of one term, and the range query types, derive `QueryTarget`** (`stack-encrypt` feature). Why: the query of a field of a stored record infers its query type from the stored type of the field. `keyset.encrypt_with(EncryptedUser::EMAIL.query::<op::Eq>(), value)` returns a `TextEqQuery`, with no type on the `let`.

Each query type is the query struct of its own stored type, for each operator of that type. EQL's SQL supports no other pair.

Each query type states the plaintext of its query. A query type of one term states the plaintexts of the older target, such as `String` and `Option<String>` for `TextEqQuery`.

The six query types of one text search term derive it too: `TextSearchEqualityQuery`, `TextSearchOrderQuery`, `TextSearchMatchQuery`, and the three `TextSearchOre` types of the same names. Each is the query struct of `TextSearch` or `TextSearchOre` for each operator of its term. So the query of `op::Lt` on a `TextSearch` field returns a `TextSearchOrderQuery`. Its `From` impl turns it into the `TextSearchQuery` that SQL binds.

Each range query type is the query of `op::Between`, with the low bound in `lo` and the high bound in `hi`. It takes a pair of two values, such as `(i32, i32)`. For one keyset, value, and column, a query has the terms of the older target. A block ORE term has the order of the older term.

`QueryBloomFilter` implements `EncryptedFrom<String>`. A conversion of match terms with no position returns `OutputError::TermNotWritten`. A match query of text with no token does not reach it: the engine refuses that text first, with `TermError::EmptyTermText`.

Some query types do not get the derive:

- The query types of two terms: `TextOrdQuery`, `TextOrdOpeQuery`, and `TextOrdOreQuery`.
- The query types of optional terms: `TextSearchQuery` and `TextSearchOreQuery`. Their SQL takes a query with at least one of its three terms. A program converts a query type of one text search term into one of them.

The SQL bundle and the TypeScript types do not change.
