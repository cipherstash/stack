---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package: **a declaration opens the `TextEq` that it stored** (`stack-encrypt` feature). `TextEq` implements `stack_encrypt::sealed::Reader`. It gives a visitor the outputs that the declaration wrote: `c`, `path`, each label of `l`, then `eq`. So `email.decrypt(stored.transcode()?, &cipher)` opens it.

- `path` is a label of `i`: the table, then the column. `eq` is a term of the bytes that `hm` encodes. `v` is not given.
- Each label of `l` is a label node under its key, in the order of the keys, such as `tenant_id` then `unique_id`. A declaration writes them in that order too.
- The reader does not check `i`, or a label. The declaration compares each label with its own path, partition, and bind. A `TextEq` for another table, column, or tenant is refused with `Error::ContextMismatch`, before any key is requested. A frame in `l` that is not the frame of a label value is refused with `Error::Input`, also before any key is requested.
- A declaration with a labelled partition or bind opens the `TextEq` that it stored. So does a `given` partition: it reads the tenant from `l`. A label that the declaration does not name is not read.
- A `TextEq` with a label in `l` under `c`, `path`, or `eq` is refused with `Error::UnsupportedShape`.
- A `TextEq` of the older target opens with the declaration too.
- A `c` that cannot be read gives the errors of a `Ciphertext`. An `hm` that is not hex is refused with `Error::Other`.

The SQL bundle and the TypeScript types do not change.
