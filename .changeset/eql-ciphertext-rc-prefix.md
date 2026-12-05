---
'@cipherstash/eql': minor
---

`eql-bindings`, the Rust crate released with this package, reads an EQL v4 value whose `c` starts with `rc:1:`. The crate still reads a value whose `c` starts with `stack-encrypt:1:`. With the same base64 after the prefix, both open to the same value. Any other prefix is still refused with the error "unsupported EQL ciphertext producer or version".

This release still writes `stack-encrypt:1:`. A later release will write `rc:1:`. A reader from before this release cannot open a value that starts with `rc:1:`. So upgrade every program that reads EQL values to this release before any program that writes them moves to the later release. Values already stored keep `stack-encrypt:1:` and still open, so nothing needs to be encrypted again.

The SQL bundle and the TypeScript types do not change.
