---
"@cipherstash/stack": minor
"@cipherstash/stack-drizzle": minor
"@cipherstash/stack-supabase": minor
"@cipherstash/wizard": minor
"@cipherstash/migrate": minor
"stash": minor
---

Node.js 24 is now the minimum supported version. `engines.node` is `>=24` in
every package that declares one. `stash doctor` fails on an earlier Node, and
the wizard refuses to start on one. CI now tests Node 24 and 26.

Node 22 reaches end of life on 30 April 2027, and Node 24 is supported until
April 2028.

If your application runs on Node 22, move it to Node 24 before you take this
release. AWS Lambda (`nodejs24.x`) and Vercel both offer Node 24.
