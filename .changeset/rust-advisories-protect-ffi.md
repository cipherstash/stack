---
'@cipherstash/protect-ffi': patch
---

The native binding is built with patched versions of Rust dependencies that have published advisories, among them `block-buffer`, `crossbeam-epoch` and `serde_json`. The API does not change.
