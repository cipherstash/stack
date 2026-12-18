---
'@cipherstash/stack-prisma': minor
---

Move the Prisma integration from Prisma Next 0.17 to **Prisma 8** (tested on
`@prisma/orm-*` 8.0.0-rc.28 and 8.0.0-rc.29). Consuming apps must move to
Prisma 8 to use this release; stay on 1.2.x for Prisma Next 0.17.

As with the 0.17 move in 1.1.0, this ships as a minor release: the integration
tracks an upstream surface that has not reached its stable release yet.

- **Peer dependencies.** `@prisma/orm-framework`, `@prisma/orm-family-sql`,
  `@prisma/orm-target-postgres` and `@prisma/orm-toolchain` are now all peers at
  `>=8.0.0-rc.28 <9`, so an app holds one copy of each. An app lists them beside
  `@prisma/orm-postgres`. Use the `prisma` CLI version whose
  `@prisma/orm-toolchain` dependency is the same version, or it refuses to run
  with `CLI.SECOND_PACKAGE_COPY`.
- **Config and commands.** `prisma-next.config.ts` becomes `prisma.config.ts`,
  with the extension under `orm: ormConfig({ extensions: [cipherstash] })` inside
  `definePrismaConfig`. `prisma-next contract emit` is `prisma contract emit`,
  and `prisma-next migrate` is `prisma db migrate`.
- **Data types.** Every encrypted column now names a data type,
  `cipherstash/eql-v3-<name>`, which Prisma 8 stores in the contract in place of
  the database type name. When Prisma's `data-type-in-contract` upgrade script
  asks for a codec's data type, codec `cipherstash/eql-v3/eql_v3_<name>@1` is
  `cipherstash/eql-v3-<name>`, with `-` for every `_` in the name.
- **Stored contracts and migrations.** Prisma 8 refuses the 0.17 format. Deploy
  pending migrations before upgrading, and afterwards replace
  `migrations/cipherstash/` and sign each database. The steps are under
  "Upgrading from Prisma Next 0.17" in the package README.
- **PostgreSQL 15** is the oldest supported version.

Encrypted values are unaffected: the `public.eql_v3_*` domains, the payload
format and the `eql*` operators are the same.
