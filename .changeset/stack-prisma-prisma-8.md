---
'@cipherstash/stack-prisma': minor
---

Move the Prisma integration from Prisma Next 0.17 to **Prisma 8** (tested on
`@prisma/orm-*` 8.0.0-rc.29 with `prisma` 8.0.0-rc.45, and on 8.0.0-rc.28 with
`prisma` 8.0.0-rc.43). Consuming apps must move to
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
  and `prisma-next migrate` is `prisma db migrate`. The first line of
  `schema.prisma` must be `// use prisma-8`, and the client takes the contract
  as a value: `postgres({ contract: contractFromJson<Contract>(contractJson) })`.
- **Data types.** Every encrypted column now names a data type,
  `cipherstash/eql-v3-<name>`, which Prisma 8 stores in the contract in place of
  the database type name. When Prisma's `data-type-in-contract` upgrade script
  asks for a codec's data type, codec `cipherstash/eql-v3/eql_v3_<name>@1` is
  `cipherstash/eql-v3-<name>`, with `-` for every `_` in the name.
- **Stored contracts and migrations.** Prisma 8 refuses the 0.17 format, and
  Prisma's upgrade scripts rewrite it, `migrations/cipherstash/` included.
  Deploy pending migrations before upgrading. Afterwards **sign each existing
  database before the first `prisma contract emit` or `prisma migration plan`**:
  both add the EQL 3.1.0 upgrade, and Prisma neither signs nor migrates a
  database that was emitted or planned for first. Prisma's own upgrade guide
  runs `prisma contract emit` in many of its steps, so run its scripts and hold
  its commands until the database is signed. The steps, in order, and the way
  back if you emitted first, are under "Upgrading from Prisma Next 0.17" in the
  package README. They were run against a database built by 1.2.1.
- **Column types are matched by name.** The `eql_v3_*` column types are
  Postgres domains, and Prisma 8 checks a domain column by the name Postgres
  reports for it, without a schema. Keep `public` on the `search_path` of the
  connection Prisma migrates with, as it is by default.
- **Indexes on encrypted columns.** An `@@index` expression is now a `sql`
  literal: ``expression: sql`eql_v3.eq_term(email)` ``. Prisma 8 also checks the
  database against the contract after it migrates, so it refuses an EQL upgrade
  (`MIGRATION.SCHEMA_VERIFY_FAILED`, nothing changed) while such indexes are
  declared, because the upgrade drops them. The upgrade steps in the README say
  how to carry the indexes through this upgrade and later ones. Under Prisma
  Next the indexes were dropped without a word.
- **A value that was never encrypted is refused before it reaches Postgres.**
  The codec now throws `RUNTIME.ENCODE_FAILED` whenever an encrypted column
  value arrives without ciphertext, and says whether the bulk-encrypt middleware
  was never created or was left out of `postgres({ middleware })`. Before, the
  second case sent a placeholder that Postgres rejected with a domain error.
  Prisma's `planContentHash(plan)` encodes without middleware, so it throws the
  same error for a plan that holds a value not yet encrypted.
- **PostgreSQL 15** is the oldest supported version.

Encrypted values are unaffected: the `public.eql_v3_*` domains, the payload
format and the `eql*` operators are the same.
