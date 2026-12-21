---
'stash': minor
---

Support Prisma 8 projects. `stash init`, `stash eql install` and
`stash encrypt backfill` now recognise a `prisma.config.*` that calls
`definePrismaConfig`, as well as any `@prisma/orm-*` or
`@cipherstash/stack-prisma` dependency. A Prisma 7 project, which also has a
`prisma.config.ts`, is not treated as Prisma 8, and neither is a config that
only mentions `definePrismaConfig` in a comment or a string.

A project still on the Prisma Next preview (a `prisma-next.config.*`, a
`prisma-next` or `@prisma-next/cli` dependency, or an `@prisma/orm-*` package at
0.x) is told so. `stash eql install` and `stash encrypt backfill` name the
commands that project has (`prisma-next migrate`, `prisma-next contract emit`),
and `stash init`, `stash eql install` and `stash decrypt drop` point at the
upgrade to Prisma 8, since current `@cipherstash/stack-prisma` releases need it.

Next steps and error messages name the Prisma 8 commands (`prisma contract
emit`, `prisma migration plan`, `prisma db migrate`) and run the project's own
`prisma` rather than a one-off download, which the Prisma CLI refuses. The
bundled skills cover Prisma 8, including the upgrade from Prisma Next 0.17.
