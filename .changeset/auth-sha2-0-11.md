---
"@cipherstash/auth": patch
---

The native and wasm builds now hash with sha2 0.11 in place of sha2 0.10.
The hasher wipes its state from memory when it is done. Every digest is the
same as before. The package's API is unchanged.
