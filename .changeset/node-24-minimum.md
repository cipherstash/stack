---
"@cipherstash/stack": major
"@cipherstash/stack-drizzle": major
"@cipherstash/stack-supabase": major
"@cipherstash/wizard": major
"@cipherstash/migrate": major
"stash": major
---

Node.js 24 is now the minimum supported version. `engines.node` is `>=24` in
every package, and `stash doctor` fails on an earlier Node. Node 22 reaches
end of life on 30 April 2027. CI now tests Node 24 and 26.

Node 24 bundles OpenSSL 3.5, which offers the hybrid post-quantum key exchange
`X25519MLKEM768` by default. The requests `@cipherstash/stack` makes to CTS
through Node's own `fetch` use it once CTS's load balancer supports it. Node 22
bundles OpenSSL 3.0, which cannot.

If your application runs on Node 22, move it to Node 24 before you take this
release. AWS Lambda (`nodejs24.x`) and Vercel both offer Node 24.
