---
"@cipherstash/nextjs": patch
---

The package no longer lists `@rollup/rollup-linux-x64-gnu` as an optional dependency. It was a build workaround the package never used at runtime, so installs on Linux x64 no longer download rollup's native binary.
