---
"@cipherstash/auth": patch
---

The native binaries now use aws-lc-rs 1.18.1 and aws-lc-sys 0.45.0. They fix
GHSA-xv35-xp83-5wrf, which affects aws-lc-rs 1.18.0 and aws-lc-sys before
0.45.0. The package does not call the affected code. The package's API is
unchanged.
