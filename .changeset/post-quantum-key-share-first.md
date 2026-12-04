---
"@cipherstash/auth": patch
"@cipherstash/protect-ffi": patch
---

The native Node builds now offer a hybrid post-quantum key exchange first when
they connect to CTS and ZeroKMS. The ClientHello carries an `X25519MLKEM768`
key share beside the X25519 one. A server that chooses the hybrid group, which
the CTS and ZeroKMS load balancers will support, can agree on it in one round
trip. That protects traffic recorded today from being decrypted later by a
quantum computer. A server that prefers X25519, or does not support the hybrid
group, uses the X25519 share, as before.

Before this change the hybrid group was supported but listed last, with no key
share sent for it. Depending on the server, that gave either a classical key
exchange or an extra round trip on the first connection to each server. The WASM builds are
unchanged: they connect through the runtime's `fetch`, and its TLS.
