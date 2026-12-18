---
'stash': minor
---

Support Prisma 8 projects. `stash init`, `stash eql install` and
`stash encrypt backfill` now recognise a `prisma.config.*` that calls
`definePrismaConfig`, as well as any `@prisma/orm-*` or
`@cipherstash/stack-prisma` dependency. A Prisma 7 project, which also has a
`prisma.config.ts`, is not treated as Prisma 8.

Next steps and error messages name the Prisma 8 commands (`prisma contract
emit`, `prisma migration plan`, `prisma db migrate`) and run the project's own
`prisma` rather than a one-off download, which the Prisma CLI refuses. The
bundled skills cover Prisma 8, including the upgrade from Prisma Next 0.17.
