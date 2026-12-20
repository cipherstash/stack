<div align="center">
  <h1>@cipherstash/stack-prisma</h1>

  <p><b>Searchable field-level encryption for Postgres with <a href="https://www.npmjs.com/package/prisma">Prisma 8</a>. It uses <a href="https://www.npmjs.com/package/@cipherstash/stack">@cipherstash/stack</a> and the <a href="https://cipherstash.com/docs/stack/platform/eql?utm_source=github&utm_medium=stack_prisma_readme">EQL bundle</a>.</b></p>

  <a href="https://www.npmjs.com/package/@cipherstash/stack-prisma"><img alt="npm version" src="https://img.shields.io/npm/v/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
  <a href="https://www.npmjs.com/package/@cipherstash/stack-prisma"><img alt="npm downloads" src="https://img.shields.io/npm/dm/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
  <a href="https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next?utm_source=github&utm_medium=stack_prisma_readme"><img alt="Docs" src="https://img.shields.io/badge/Docs-333333.svg?style=for-the-badge&logo=readthedocs&labelColor=333"></a>
  <a href="https://discord.gg/5qwXUFb6PB"><img alt="Discord" src="https://img.shields.io/badge/Join%20the%20community-blueviolet.svg?style=for-the-badge&logo=Discord&labelColor=000000"></a>
  <a href="https://github.com/cipherstash/stack/blob/main/LICENSE.md"><img alt="License" src="https://img.shields.io/npm/l/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
</div>

Declare encrypted columns in `schema.prisma`. Prisma's migrations then install EQL together with your tables, so you do not install EQL as a separate step.

EQL (Encrypt Query Language) is the SQL that stores and queries encrypted values in Postgres.

Read the [full documentation](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next).

## Features

- Encrypted column types for text, integers, floats, numerics, dates, timestamps, booleans, and JSON. The name of each type says how you can query it: `cipherstash.TextSearch()`, `cipherstash.DoubleOrd()`.
- Searchable encryption: equality, free-text search, range, ordering, and JSON path and containment queries.
- Type-safe query operators that start with `eql`, such as `eqlEq`, `eqlMatch`, `eqlGt`, and `eqlAsc`.
- Bulk encryption and decryption. Each query makes one request to CipherStash for each `(table, column)` pair.
- One-call setup with `cipherstashFromStack({ contractJson })`. You do not maintain a second schema for `@cipherstash/stack`.
- Plaintext is redacted wherever JavaScript turns a value into text implicitly: `toJSON`, `toString`, `util.inspect`, and similar.

## Installation

```bash
npm install @cipherstash/stack @cipherstash/stack-prisma
```

You need Prisma 8 and PostgreSQL 15 or later.

Keep every `@prisma/orm-*` package on one version. Use the `prisma` CLI release whose `@prisma/orm-toolchain` dependency is that same version. When the versions differ, the CLI stops with `CLI.SECOND_PACKAGE_COPY`.

Keep `public` on the `search_path` of the connection that Prisma migrates with. That is the Postgres default. The encrypted column types are Postgres domains in the `public` schema, and Prisma checks a column by the type name that Postgres reports.

If your project uses Prisma Next 0.17, follow [Upgrading from Prisma Next 0.17](#upgrading-from-prisma-next-017).

## Quick start

Declare the encrypted columns in your schema:

```prisma
// prisma/schema.prisma
// use prisma-8

model User {
  id            String @id
  email         cipherstash.TextSearch()
  salary        cipherstash.DoubleOrd()
  birthday      cipherstash.DateOrd()
  preferences   cipherstash.Json()
}
```

Add the extension to your Prisma config:

```typescript
// prisma.config.ts
import "dotenv/config"
import cipherstash from "@cipherstash/stack-prisma/control"
import {
  defineConfig as ormConfig,
  postgres15,
  postgresDriver,
} from "@prisma/orm-postgres/config"
import { definePrismaConfig } from "prisma/config"

export default definePrismaConfig({
  orm: ormConfig({
    contract: {
      path: "./prisma/schema.prisma",
      // The oldest PostgreSQL you deploy to: postgres15 to postgres18.
      requiredCapabilities: [...postgres15, ...postgresDriver],
    },
    output: "src/prisma",
    extensions: [cipherstash],
    db: { connection: process.env["DATABASE_URL"]! },
  }),
})
```

List the required capabilities in one place only. The config entry above works on every Prisma 8 version this package supports. From 8.0.0-rc.29, Prisma also reads a `capabilities` block in the schema. `prisma orm init` writes that block. Prisma refuses a contract that lists capabilities in both places, with `CONTRACT.ARGUMENT_INVALID`.

Build the client with the CipherStash extensions and middleware:

```typescript
// src/db.ts
import "dotenv/config"
import { cipherstashFromStack } from "@cipherstash/stack-prisma/v3"
import postgres from "@prisma/orm-postgres/runtime"
import { contractFromJson } from "@prisma/orm-postgres/static"
import type { Contract } from "./prisma/contract.d"
import contractJson from "./prisma/contract.json" with { type: "json" }

export const contract = contractFromJson<Contract>(contractJson)

const cipherstash = await cipherstashFromStack({ contractJson })

export const db = postgres({
  contract,
  extensions: cipherstash.extensions,
  middleware: cipherstash.middleware,
})
```

Log in, then create and apply the first migration:

```bash
npx stash auth login                      # one-time, per developer
prisma contract emit
prisma migration plan --name initial
prisma db migrate                         # installs EQL bundle + your schema
```

Write encrypted values and search them:

```typescript
import { EncryptedString, decryptAll } from "@cipherstash/stack-prisma/runtime"

await db.orm.public.User.create({
  id: "user-0",
  email: EncryptedString.from("alice@example.com"),
  // ...
})

const rows = await db.orm.public.User
  .where((u) => u.email.eqlMatch("example.com"))
  .all()

await decryptAll(rows)
console.log(await rows[0]?.email.decrypt())
```

The [full documentation](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next) lists every encrypted column type and all 23 query operators, including encrypted JSONPath comparisons. The documentation also covers the options you can override, the security model, and the known limitations.

## Subpath exports

| Subpath | What it exports |
| --- | --- |
| `./v3` | Everything for EQL v3: `cipherstashFromStack`, the `eql*` query operations, `eqlAsc` and `eqlDesc`, `eqlJsonPathAsc` and `eqlJsonPathDesc`, the envelope classes, `bulkEncryptMiddlewareV3`, and the SDK adapter |
| `./stack` | One-call setup with `@cipherstash/stack`: `cipherstashFromStack`, `deriveStackSchemasV3`, and `createCipherstashV3Sdk` |
| `./control` | `SqlControlExtensionDescriptor`: the contract space, the pack metadata, and the v3 codec lifecycle hooks |
| `./runtime` | The envelope classes, `CipherstashSdk`, the v3 codec runtime, `decryptAll`, and `bulkEncryptMiddlewareV3` |
| `./pack` | `cipherstashPackMeta`, for writing a contract in TypeScript |
| `./column-types` | The v3 column type factories, such as `text`, `textSearch`, `integerOrd`, `bigIntOrd`, `date`, `boolean`, and `json` |
| `./codec-types` | `CodecTypes`: the type map, keyed by codec id, that a generated `contract.d.ts` imports |
| `./operation-types` | `QueryOperationTypes`: the types of the `eql*` operators, which a generated `contract.d.ts` imports |

`./control` and `./runtime` are tree-shakable. `./stack` uses `./runtime` and also imports `@cipherstash/stack`.

If you implement `CipherstashSdk` for another key management service, do not import `./stack`. Your bundle then leaves out `@cipherstash/stack`.

## Authentication

You can authenticate to CipherStash in two ways.

### Local profile, for development

`npx stash auth login` logs you in through the browser and saves credentials in the CipherStash profile, `~/.cipherstash`. The command also generates a key and grants that key access to the default keyset.

### Environment variables, for production

Use the four `CS_*` environment variables in production deployments and on continuous integration (CI) runners: `CS_WORKSPACE_CRN`, `CS_CLIENT_ID`, `CS_CLIENT_KEY`, and `CS_CLIENT_ACCESS_KEY`. The [authentication docs](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next#authentication) have the details.

## Example

A runnable example is in [the `examples/prisma` directory](https://github.com/cipherstash/stack/tree/main/languages/typescript/examples/prisma). The example includes a Postgres database that runs with Docker Compose, and a `User` schema with six encrypted column types. The example's script runs every category of operator against a live workspace in ZeroKMS, the CipherStash key management service.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-stacked-dark.svg">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-dark.svg">
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-stacked-light.svg">
    <img alt="CipherStash architecture: encryption and decryption happen in your TypeScript app; only ciphertext (EQL JSON) is stored in your PostgreSQL database. ZeroKMS issues a unique key per value, derived in your app. Plaintext and keys never reach CipherStash, and every decryption is logged for audit." width="880" src="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-light.svg">
  </picture>
</p>

Your application encrypts and decrypts. The codecs encrypt each value you write, and the `eql*` operators encrypt the values you search for. Postgres only receives ciphertext: [EQL payloads](https://github.com/cipherstash/encrypt-query-language) in `eql_v3_*` column domains.

[ZeroKMS](https://cipherstash.com/docs/stack/cipherstash/kms?utm_source=github&utm_medium=stack_prisma_readme) issues a key for each value, in bulk. Plaintext and keys never reach CipherStash. Every decryption is logged for audit.

## Upgrading from Prisma Next 0.17

Upgrade Prisma and this package in the same change. `@cipherstash/stack-prisma` 1.3.0 and later do not run on Prisma Next 0.17. Versions 1.2.x and earlier do not run on Prisma 8. Prisma 8 stores contracts and migrations in a new format and refuses the old format. Prisma 8 also needs PostgreSQL 15 or later.

Your encrypted values do not change. The column domains, the payload format, and the `eql*` operators are the same. Rows written by 1.2.x read and query the same after the upgrade.

### Sign every database before you emit or plan

Sign every existing database before you first run `prisma contract emit` or `prisma migration plan` on Prisma 8. In the steps below, that means step 4 before step 5. `prisma db sign` records in a database which contract the database matches.

Both commands copy the EQL 3.1.0 upgrade into `migrations/cipherstash/`. After that copy, Prisma can no longer sign or migrate a database that is not signed:

- Prisma does not sign a database that has not applied every extension migration on disk. The error is `MIGRATION.SIGN_INVARIANTS_MISSING`.
- Prisma does not migrate a database that it has not signed. The error is `MIGRATION.SIGNATURE_NOT_IN_GRAPH`.

Prisma's own upgrade guide runs `prisma contract emit` in many of its steps. While you follow that guide in step 3, run its scripts and do not run any `prisma` command it names. If you emitted or planned first, follow [Recover after emitting before signing](#recover-after-emitting-before-signing).

### Split the upgrade across two deploys

If a deploy pipeline signs and migrates your databases, release steps 2 to 4 as one deploy and steps 5 to 7 as the next. Between the two deploys, the application runs normally on the EQL version the database already has.

### Upgrade steps

1. Before you upgrade, deploy every pending migration to every database, with the release you are on now.
2. Upgrade `@cipherstash/stack-prisma`, `@cipherstash/stack`, `prisma`, and the `@prisma/orm-*` packages together. Then make three changes:
   - Replace `prisma-next.config.ts` with the `prisma.config.ts` shown in [Quick start](#quick-start).
   - Put `// use prisma-8` on the first line of `schema.prisma`.
   - Give the client a `contract`, as `src/db.ts` does in Quick start.
3. Follow Prisma's own upgrade guide, one release at a time. The guide is in the `prisma-8` agent skill, at `references/upgrade-app.md`. The guide includes scripts that rewrite your stored contracts and migrations, including `migrations/cipherstash/`. Run the scripts in the guide's order.

   The `data-type-in-contract` script stops unless you give it the data type of each codec that is not Prisma's own. For this package, codec `cipherstash/eql-v3/eql_v3_<name>@1` has data type `cipherstash/eql-v3-<name>`, with each `_` in the name written as `-`. Pass one flag for each encrypted column type you use:

   ```bash
   --data-type cipherstash/eql-v3/eql_v3_text_search@1=cipherstash/eql-v3-text-search
   ```

   Do not change `migrations/cipherstash/` after the scripts have run. Do not run `prisma contract emit` yet.
4. Sign every existing database. Use the contract as the scripts left it:

   ```bash
   prisma db sign --no-advance-ref
   ```
5. Emit the contract. This command also copies the EQL 3.1.0 upgrade into `migrations/cipherstash/`:

   ```bash
   prisma contract emit
   ```
6. Plan a migration that starts from your newest migration. Give the directory name of that newest migration:

   ```bash
   prisma migration plan --from <newest-migration-directory> --name prisma_8_contract
   ```

   This command writes an application migration with no operations. The hash of the contract changes, and the database does not. Prisma 8 records the search capabilities that a column type does not have, and Prisma Next left them out.
7. Migrate every database:

   ```bash
   prisma db migrate
   ```

   Until you run this step, a client built from the emitted contract reports `CONTRACT.SIGNATURE_MISMATCH` when it connects. The database is still signed with the contract from before the emit. Queries still run. This step removes the error.
8. When every database has migrated, regenerate `migrations/cipherstash/`. [Keeping `migrations/cipherstash/` current](#keeping-migrationscipherstash-current) shows how. A new database then installs EQL 3.1.0 directly.

### Recover after emitting before signing

If you emitted or planned before you signed, do this:

1. Delete `migrations/cipherstash/20261005T0000_upgrade_eql_v3_3_1_0`.
2. Restore `migrations/cipherstash/refs/head.json` from version control.
3. Sign every database, as in step 4.
4. Continue from step 5.

### Upgrade a project that indexes encrypted columns

This section applies when your schema has an `@@index` over an `eql_v3.*` function. Step 3 changes for every such project. Step 7 changes for some databases.

In step 3, write each index expression as a `sql` literal. `expression: "eql_v3.eq_term(email)"` becomes ``expression: sql`eql_v3.eq_term(email)` ``. Prisma refuses the quoted form with `PSL_VALUE_TYPE_INCOMPATIBLE`, and its message shows the literal to write.

The EQL upgrade drops the `eql_v3` schema and creates it again. Your indexes call `eql_v3.*` functions, so PostgreSQL drops them with the schema. What step 7 needs depends on the EQL version in the database. Read the version with this query:

```sql
SELECT eql_v3.version();
```

**The version is `3.0.6`.** Version 1.2 of this package built the database, and step 7 needs no change. The upgrade records your indexes and installs EQL 3.1.0. It then builds each index again from the recorded definition.

**The version is `3.0.4` or `3.0.5`.** An earlier version of this package built the database. Step 7 applies more than one EQL upgrade, and the earlier upgrades do not rebuild indexes. After Prisma migrates, it checks the database against your contract and finds the indexes missing. Prisma then rolls the run back with `MIGRATION.SCHEMA_VERIFY_FAILED`, and the database is unchanged.

For a database on `3.0.4` or `3.0.5`, do this between steps 6 and 7:

1. Open the `migration.ts` that step 6 wrote.
2. Make its `operations` return one `this.createIndex({...})` call for each of those indexes. Copy each call unchanged from the migration that first created the index, so that the index keeps its name.
3. Run the file with Node, as Prisma's output shows. Running the file rewrites `ops.json`:

   ```bash
   node migrations/app/<the-directory-step-6-wrote>/migration.ts
   ```

Prisma applies the EQL upgrades before your migration. Step 7 then upgrades EQL and builds the indexes in one run. This migration also works on a `3.0.6` database, because Prisma skips an index that already exists.

### Later EQL upgrades with indexes on encrypted columns

From EQL 3.1.0, each EQL upgrade in this package rebuilds your indexes itself. Keep the `@@index` lines in `schema.prisma`. Run `prisma contract emit` and `prisma db migrate` as you do for any upgrade of this package.

The upgrade does three things in one transaction:

1. It records every index that depends on the `eql_v3` schema.
2. It installs the new EQL version. PostgreSQL drops the recorded indexes at this point.
3. It builds each index again from the recorded definition. The upgrade then runs `ANALYZE` on each table.

Each index keeps its name, its definition, its comment, and its statistics targets. The upgrade reads the indexes from the database, so it also rebuilds an index that a `rawSql` operation created.

A table with such an index is locked while the upgrade runs. Reads and writes on that table wait until `prisma db migrate` finishes. A large table takes longer, because PostgreSQL builds each index from every row. Run the upgrade when the application is quiet.

The upgrade rebuilds ordinary indexes only. The upgrade stops before it changes the database when another kind of object depends on the `eql_v3` schema. Examples are a view, a row security policy, and a generated column that call an `eql_v3.*` function. The error starts with `cipherstash: the EQL upgrade stopped before it changed the database` and lists each object. Drop each listed object, run `prisma db migrate` again, and then create the object again.

### When `prisma db migrate` stops with `out of shared memory`

The EQL 3.1.0 upgrade holds about 10,800 locks until `prisma db migrate` commits. PostgreSQL with default settings reserves memory for 6,400 locks, and it can use spare shared memory for more. In our test, an idle PostgreSQL 16 server with default settings completed one EQL upgrade. A busy server can stop the run with `out of shared memory`. The database is then unchanged.

A database on EQL `3.0.4` applies three upgrades in one run. That run takes about 30,000 locks. A database on `3.0.5` applies two upgrades. That run takes about 20,400 locks. Default settings do not have enough lock memory for either run.

Set `max_locks_per_transaction` to `512` in the PostgreSQL configuration, restart PostgreSQL, and run `prisma db migrate` again. The default value is `64`. PostgreSQL reserves memory for `max_locks_per_transaction` multiplied by `max_connections` locks. With 100 connections, `512` gives room for 51,200 locks.

## Keeping `migrations/cipherstash/` current

Regenerate `migrations/cipherstash/` once every existing database has migrated to the newest EQL. Until you do, a new database installs an older EQL first.

`prisma contract emit` and `prisma migration plan` copy this package's migrations into `migrations/cipherstash/`. Neither command rewrites a directory that already exists.

The first migration, `20260601T0100_install_eql_v3_bundle`, installs EQL. The EQL version it installs depends on the package version that first generated the directory:

| Package version that generated the directory | EQL version the first migration installs |
| --- | --- |
| 1.0.0, 1.1.0, or 1.1.1 | eql-3.0.4 |
| 1.2.0 or 1.2.1 | eql-3.0.6 |
| Later versions | eql-3.1.0 |

A directory that an older version generated keeps the older install migration. Nothing reports this, because the older migration is intact.

### Regenerate the directory

Once every existing database has migrated, delete the directory and regenerate it:

```bash
rm -rf migrations/cipherstash
prisma contract emit
```

`prisma migration plan` regenerates the directory too. If it reports `MIGRATION.PLAN_ORIGIN_UNKNOWN`, add `--from <newest-migration-directory>`.

Regenerating the directory does not change your database. Prisma records each extension migration that a database has applied, as an invariant, so no migration runs twice. `prisma db migrate` reports that the database is up to date.

### What an old directory does

Most commands still work with an old `migrations/cipherstash/`, so the problem is easy to miss.

| Command | Result with an old `migrations/cipherstash/` |
| --- | --- |
| `prisma contract emit` or `prisma migration plan` | Succeeds, and keeps the old install migration without a message. Prisma finds no hash mismatch, because the migration is intact. |
| `prisma db migrate` on an existing database | Works. It applies only the EQL upgrades that the database has not applied. A 1.2.x database applies 3.1.0. A 1.0.0 or 1.1.x database applies 3.0.5, 3.0.6, and 3.1.0 in that order, so EQL is installed three more times. |
| `prisma db migrate` on a new database | Reaches the correct final state. It installs the old EQL, then installs each newer EQL over it. |
| `prisma db init` on a new database | Fails with one of the errors below. |

`prisma db init` fails on a new database with one of these errors:

- From a 1.0.0 or 1.1.x directory: `Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is not allowed by policy.`
- From a 1.2.x directory: `Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is not allowed by policy.`

`db init` only adds things. The old install migration does not include the newer EQL upgrades, so Prisma has to run them as separate migrations. `db init` does not allow that. The error message does not say so. To fix the error, delete and regenerate the directory as shown above.

### Run `prisma contract emit` after you upgrade this package

Only `prisma contract emit` and `prisma migration plan` copy new migrations into your repository. Suppose you upgrade this package and run `prisma db migrate` or `prisma db init` without running either first. The new EQL upgrades are then not on disk. Prisma skips them without a message, and your database stays on the older EQL. So run `prisma contract emit` each time you upgrade this package.

## Contributing

[`DEVELOPING.md`](https://github.com/cipherstash/stack/blob/main/languages/typescript/packages/stack-prisma/DEVELOPING.md) describes the source layout and how the package works at run time. The file explains how a value is encrypted on write: the middleware encrypts, and the codec then passes the result through. The file also explains how the package matches columns by their physical names, and where `bigint` values become `Number` at the SDK boundary.

## References

- [Full documentation](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next): column types, operator reference, security model, and known limitations.
- [CipherStash EQL reference](https://cipherstash.com/docs/stack/platform/eql): what each encrypted operator does, and the index types for search.
- [The `@cipherstash/stack` package](https://www.npmjs.com/package/@cipherstash/stack): the encryption SDK and the schema builders.
- [Prisma 8](https://www.npmjs.com/package/prisma): the framework this extension is for.

## License

MIT
