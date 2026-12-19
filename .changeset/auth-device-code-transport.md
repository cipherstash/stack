---
'@cipherstash/auth': patch
---

Reuse the same HTTP client throughout device-code login, including token polling. The Rust auth library now accepts a custom transport for this flow.
