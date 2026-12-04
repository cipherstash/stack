---
"@cipherstash/auth": patch
"@cipherstash/protect-ffi": patch
---

The native Node builds now offer a hybrid post-quantum key exchange first when
they connect to CTS and ZeroKMS. The ClientHello carries an `X25519MLKEM768`
key share beside the X25519 one. A server that supports the hybrid group,
as the CTS and ZeroKMS load balancers will, agrees on it in one round trip,
which protects traffic recorded today from being decrypted later by a quantum
computer.
A server that does not support it uses the X25519 share, as before.

Before this change the hybrid group was supported but listed last, with no key
share sent for it. Depending on the server, that gave either a classical key
exchange or an extra round trip on the first connection to each server. The WASM builds are
unchanged: they connect through the runtime's `fetch`, and its TLS.
