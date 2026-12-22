---
'@cipherstash/auth': patch
---

The native binding no longer has the `jsonwebtoken` Rust crate in its dependencies. Only its tests used the crate, so nothing about how tokens are fetched or read changes.
