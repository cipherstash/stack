---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration builds an EQL text type, and opens it** (`stack-encrypt` feature).

- `output.transcode::<TextEq>()` builds a stored type from the typed output of a declaration of Stack Encrypt. `i` is the labelled path: the table, then the column. The caller does not give them. `c`, `hm`, `ob`, and `op` have the encodings of the older target.
- `stored.into_output()` gives the typed output back, for `decrypt_typed`. A label in `l` that the declaration does not name is ignored.
- Before it asks for a key, `decrypt_typed` compares `i` with the path segments of the declaration that are labels. It compares a label whose value is in the declaration with that value. A label given with `label(given::<TenantId<u64>>())` is compared with the value of `.expect(..)`. A `decrypt_typed` call does not compile until it expects each such label. So `.expect(TenantId(42u64))` refuses the row of tenant 7 before any key is requested. `i` is always stored, so a declaration that labels no path segment refuses the value, before any key is requested.
- Before a key is requested, `into_output` checks the format of `c`. For a plaintext of a fixed width, it checks the length of `c` too. Text has no fixed width, so a sealed `i64` in the `c` of a `TextEq` passes `into_output`, and decryption refuses it.
- `Text`, `TextEq`, `TextOrd`, `TextOrdOpe`, and `TextOrdOre` get the typed half of the `stack-encrypt` derives. The derive writes a visitor for each, such as `TextEqVisitor<T>`, and the impls that use it. The text types with match terms do not get them.
- The declaration states its plaintext: `ciphertext().of::<String>()`. When `transcode` builds a type, an output of another plaintext, such as an `i64`, does not compile. `Text` and `TextEq` are also built from `of::<Option<String>>()`, because a null has an equality term. The ordered types are not.
- When `transcode` builds a type, the terms of the output must be in the order of the keys of the type. So the equality index is the first index. Other terms, or the same terms in another order, do not compile. A value read by the visitor of a type directly, as a field of a record is, has neither check when the code is compiled. A term of another type is refused when the value is built. Only decryption refuses a `c` of another plaintext in a text type.
- The other new names are `encryption::OutputError`, the error of each visitor, and `encryption::IntoOutput`, the trait of Stack Encrypt that `into_output` is a method of.

The SQL bundle and the TypeScript types do not change.
