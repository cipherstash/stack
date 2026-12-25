---
'@cipherstash/auth': patch
---

The native binding is built with `ctutils` 0.4.9 instead of 0.4.2. Versions before 0.4.4 could compile code meant to run in constant time into a branch on a secret value (RUSTSEC-2026-0385). Other Rust dependencies with published advisories move to patched versions too. The API does not change.
