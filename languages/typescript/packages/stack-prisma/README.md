<div align="center">
  <h1>@cipherstash/stack-prisma</h1>

  <p><b>Searchable field-level encryption for Postgres with <a href="https://www.npmjs.com/package/prisma">Prisma 8</a> — powered by <a href="https://www.npmjs.com/package/@cipherstash/stack">@cipherstash/stack</a> and the <a href="https://cipherstash.com/docs/stack/platform/eql?utm_source=github&utm_medium=stack_prisma_readme">EQL bundle</a>.</b></p>

  <a href="https://www.npmjs.com/package/@cipherstash/stack-prisma"><img alt="npm version" src="https://img.shields.io/npm/v/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
  <a href="https://www.npmjs.com/package/@cipherstash/stack-prisma"><img alt="npm downloads" src="https://img.shields.io/npm/dm/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
  <a href="https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next?utm_source=github&utm_medium=stack_prisma_readme"><img alt="Docs" src="https://img.shields.io/badge/Docs-333333.svg?style=for-the-badge&logo=readthedocs&labelColor=333"></a>
  <a href="https://discord.gg/5qwXUFb6PB"><img alt="Discord" src="https://img.shields.io/badge/Join%20the%20community-blueviolet.svg?style=for-the-badge&logo=Discord&labelColor=000000"></a>
  <a href="https://github.com/cipherstash/stack/blob/main/LICENSE.md"><img alt="License" src="https://img.shields.io/npm/l/@cipherstash/stack-prisma.svg?style=for-the-badge&labelColor=000000"></a>
</div>

Declare encrypted columns directly in `schema.prisma`, and the framework's migration system installs the EQL bundle in the same control-plane sweep that creates your tables. No separate "install EQL" step.

📖 **[Full documentation →](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next)**

## Features

- 🔒 Domain-named encrypted column types for text, integers, floats, numerics, dates, timestamps, booleans, and JSON — the name encodes the query capability (`cipherstash.TextSearch()`, `cipherstash.DoubleOrd()`, …)
- 🔍 Searchable encryption — equality, free-text search, range, order, JSON path and containment
- 🎯 Type-safe query operators — the EQL-derived `eql*` vocabulary (`eqlEq`, `eqlMatch`, `eqlGt`, `eqlAsc`, …)
- ⚡ Bulk encrypt / bulk decrypt coalescing — one SDK round-trip per `(table, column)` group per query
- 🧩 One-call setup via `cipherstashFromStack({ contractJson })` — no duplicate stack schema to maintain
- 🛡️ Plaintext redaction on every implicit serialisation path (`toJSON`, `toString`, `util.inspect`, …)

## Installation

```bash
npm install @cipherstash/stack @cipherstash/stack-prisma
```

Requires Prisma 8 and PostgreSQL 15 or later. Keep every `@prisma/orm-*` package on one
version, and use the `prisma` CLI version whose `@prisma/orm-toolchain` dependency is that
same version: the CLI refuses to run with `CLI.SECOND_PACKAGE_COPY` when they differ.

The encrypted column types are Postgres domains in the `public` schema, and Prisma
checks a column by the name Postgres reports for its type. Keep `public` on the
`search_path` of the connection Prisma migrates with, as it is by default.

### Upgrading from Prisma Next 0.17

Prisma 8 stores contracts and migrations in a new format and refuses the old
one, so `@cipherstash/stack-prisma` 1.3.0 and later do not run on Prisma Next
0.17, and 1.2.x and earlier do not run on Prisma 8. Upgrade both in the same
change. PostgreSQL 15 is the oldest version Prisma 8 supports.

**Sign every existing database before the first `prisma contract emit` or
`prisma migration plan` on Prisma 8** (step 4 before step 5). Both commands copy
the EQL 3.1.0 upgrade into `migrations/cipherstash/`. Prisma does not sign a
database that has not applied every extension migration on disk
(`MIGRATION.SIGN_INVARIANTS_MISSING`), and does not migrate a database it has
not signed (`MIGRATION.SIGNATURE_NOT_IN_GRAPH`), so a database you emit or plan
for first can do neither. Prisma's own upgrade guide runs `prisma contract emit`
in many of its steps: while you follow it in step 3, run its scripts and hold
back every `prisma` command it names. If you emitted first anyway, the way back
is below the steps.

If a deploy pipeline signs and migrates your databases, ship steps 2 to 4 as one
deploy and steps 5 to 7 as the next. The application runs normally in between,
on the EQL version the database already has.

1. **Before you upgrade**, deploy every pending migration to every database with
   the release you are on.
2. Upgrade `@cipherstash/stack-prisma`, `@cipherstash/stack`, `prisma` and the
   `@prisma/orm-*` packages together. Replace `prisma-next.config.ts` with the
   `prisma.config.ts` shown below, put `// use prisma-8` on the first line of
   `schema.prisma`, and give the client a `contract` as shown below.
3. Follow Prisma's own upgrade guide, one release at a time. It ships in the
   `prisma-8` agent skill (`references/upgrade-app.md`) and includes the scripts
   that rewrite your stored contracts and migrations, `migrations/cipherstash/`
   included. Run the scripts in the guide's order. Its `data-type-in-contract`
   script needs the data type of each codec that is not Prisma's, and stops
   without them. Ours follow one rule: codec
   `cipherstash/eql-v3/eql_v3_<name>@1` is data type `cipherstash/eql-v3-<name>`,
   with `-` for every `_` in the name. Pass one flag for each encrypted column
   type you use:

   ```bash
   --data-type cipherstash/eql-v3/eql_v3_text_search@1=cipherstash/eql-v3-text-search
   ```

   Leave `migrations/cipherstash/` as the scripts wrote it for now, and do not
   run `prisma contract emit` yet.
4. Sign every existing database, with the contract as the scripts left it:

   ```bash
   prisma db sign --no-advance-ref
   ```
5. Emit the contract:

   ```bash
   prisma contract emit
   ```

   This also copies the EQL 3.1.0 upgrade into `migrations/cipherstash/`.
6. Plan from your newest migration, by its directory name:

   ```bash
   prisma migration plan --from <newest-migration-directory> --name prisma_8_contract
   ```

   This writes an application migration with no operations: Prisma 8 records
   the search capabilities a column type does not have, which Prisma Next left
   out, so the contract's hash changes and the database does not.
7. Migrate every database:

   ```bash
   prisma db migrate
   ```

   Until this step, a client built from the emitted contract reports
   `CONTRACT.SIGNATURE_MISMATCH` when it connects, because the database is
   still signed with the contract from before the emit. Queries run all the
   same, and this step clears it.
8. When every database has migrated, regenerate `migrations/cipherstash/` as
   described in the next section, so that a new database installs EQL 3.1.0
   directly.

If you emitted or planned before signing, delete
`migrations/cipherstash/20261005T0000_upgrade_eql_v3_3_1_0`, restore
`migrations/cipherstash/refs/head.json` from version control, sign, and carry on
from step 5.

**If you index encrypted columns** (an `@@index` over an `eql_v3.*` function),
two things change:

- In step 3, an index expression becomes a `sql` literal:
  `expression: "eql_v3.eq_term(email)"` is now
  ``expression: sql`eql_v3.eq_term(email)` ``. Prisma refuses the quoted form
  with `PSL_VALUE_TYPE_INCOMPATIBLE` and prints the literal to write.
- Step 7 fails as written. The EQL upgrade drops those indexes, Prisma checks
  the database against your contract after it migrates, finds them missing and
  rolls the run back with `MIGRATION.SCHEMA_VERIFY_FAILED`. Nothing has changed
  when that happens. Between steps 6 and 7, open the `migration.ts` that step 6
  wrote and make its `operations` return one `this.createIndex({...})` for each
  of those indexes. Copy each call unchanged from the migration that first
  created the index, so that it keeps its name. Then run the file with Node, as
  Prisma prints, to rewrite `ops.json`:

  ```bash
  node migrations/app/<the-directory-step-6-wrote>/migration.ts
  ```

  Prisma applies the EQL upgrade before your migration, so step 7 then upgrades
  EQL and rebuilds the indexes in one run.

Every later EQL upgrade is refused the same way while those indexes are in the
contract. Take them out before it and put them back after it:

1. Before you upgrade this package, remove the `@@index` lines over `eql_v3.*`
   from `schema.prisma`, then run `prisma contract emit`,
   `prisma migration plan --name drop_eql_indexes` and `prisma db migrate` on
   every database. Encrypted queries keep working and sequential-scan until
   step 2 is done.
2. Upgrade the package, put the `@@index` lines back, and run
   `prisma contract emit`, `prisma migration plan --name add_eql_indexes` and
   `prisma db migrate`. That one run upgrades EQL and then builds the indexes.

Changing an index's `name:` does not rebuild it (Prisma plans a rename, which
fails because the index is gone), and Prisma refuses a hand-written migration
that changes nothing in the contract. Having the upgrade put the indexes back
itself is tracked in
[cipherstash/stack#918](https://github.com/cipherstash/stack/issues/918).

Encrypted values are not touched: the column domains, the payload format and the
`eql*` operators are the same. Rows written by 1.2.x read and query the same
after the upgrade.

### Keeping `migrations/cipherstash/` current

`prisma contract emit` and `prisma migration plan` copy this package's
migrations into `migrations/cipherstash/`, and never rewrite a directory that
already exists.
The first one, `20260601T0100_install_eql_v3_bundle`, installs EQL. 1.0.0, 1.1.0
and 1.1.1 shipped it at **eql-3.0.4**, 1.2.0 and 1.2.1 at **eql-3.0.6**, and
later versions at **eql-3.1.0**. A `migrations/cipherstash/` first generated by an
older version therefore keeps the older install forever. It is old, not corrupt,
so nothing reports it.

**Once every existing database has migrated, delete the directory and regenerate
it:**

```bash
rm -rf migrations/cipherstash
prisma contract emit
```

`prisma migration plan` regenerates it too. If it answers
`MIGRATION.PLAN_ORIGIN_UNKNOWN`, add `--from <newest-migration-directory>`.

Your database is untouched by this. Prisma records each extension migration a
database has applied as an invariant, so none runs twice, and `prisma db migrate`
reports that the database is up to date.

Skipping this is not always fatal, which is why it is easy to miss:

| You run | With a stale `migrations/cipherstash/` |
| --- | --- |
| `prisma contract emit` or `prisma migration plan` | Succeeds. The stale install migration is kept silently: there is no hash mismatch, because it is intact, just old. |
| `prisma db migrate` (existing database) | Correct: applies only the EQL upgrades the database has not applied. A 1.2.x database applies 3.1.0. A 1.0.0 or 1.1.x database applies 3.0.5, 3.0.6 and 3.1.0, in that order, so the EQL bundle is re-installed three times. |
| `prisma db migrate` (fresh database) | Correct end state, but installs the stale bundle and then immediately re-installs each newer one over it. |
| `prisma db init` (fresh database) | **Fails.** From a 1.0.0 or 1.1.x directory: `Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is not allowed by policy.` From a 1.2.x directory: `Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is not allowed by policy.` `db init` only adds things, and the stale install migration does not cover the newer EQL upgrades, so Prisma has to run them as separate migrations, which `db init` does not allow. The message does not say so. The remedy is the `rm -rf` above. |

Only `prisma contract emit` and `prisma migration plan` copy new migrations into
your repo. If you upgrade this package and run `prisma db migrate` or
`prisma db init` **without** either first, the new EQL upgrades are not on disk
and are silently skipped: your database stays on the older bundle. Always run
`prisma contract emit` after upgrading this package.

## Quick start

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

List the required capabilities in one place only. The config entry above works
on every Prisma 8 version this package supports. From 8.0.0-rc.29 Prisma also
reads a `capabilities` block in the schema, which `prisma orm init` writes, and
refuses a contract that lists them in both (`CONTRACT.ARGUMENT_INVALID`).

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

```bash
npx stash auth login                      # one-time, per developer
prisma contract emit
prisma migration plan --name initial
prisma db migrate                         # installs EQL bundle + your schema
```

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

See the [full documentation](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next) for the complete encrypted column reference, all 23 query operators (including encrypted JSONPath comparisons), the override surface, security model, and known limitations.

## Subpath exports

| Subpath          | Purpose                                                                                                |
| ---------------- | ------------------------------------------------------------------------------------------------------ |
| `./v3`           | The complete EQL v3 surface: `cipherstashFromStack`, the `eql*` query operations, `eqlAsc`/`eqlDesc`, `eqlJsonPathAsc`/`eqlJsonPathDesc`, envelopes, `bulkEncryptMiddlewareV3`, SDK adapter |
| `./stack`        | One-call setup against `@cipherstash/stack`: `cipherstashFromStack`, `deriveStackSchemasV3`, `createCipherstashV3Sdk` |
| `./control`      | `SqlControlExtensionDescriptor` (contract space + pack meta + v3 codec lifecycle hooks)                |
| `./runtime`      | Envelope classes + `CipherstashSdk` + v3 codec runtime + `decryptAll` + `bulkEncryptMiddlewareV3`      |
| `./pack`         | `cipherstashPackMeta` for TS contract authoring                                                        |
| `./column-types` | The v3 domain factories: `text` / `textSearch` / `integerOrd` / `bigIntOrd` / `date` / `boolean` / `json` / … |
| `./codec-types`  | `CodecTypes` — the codec-id-keyed type map generated `contract.d.ts` files import                      |
| `./operation-types` | `QueryOperationTypes` — the `eql*` operator type surface generated `contract.d.ts` files import     |

`./control` and `./runtime` are tree-shakable. `./stack` sits on top of `./runtime` and additionally pulls in `@cipherstash/stack`; consumers who implement `CipherstashSdk` against a different KMS skip `./stack` and pay no `@cipherstash/stack` bundle cost.

## Authentication

There are 2 main ways to authenticate to CipherStash:

### Local profile (Dev)

`npx stash auth login` lets you log in via the browser and saves credentials in the CipherStash profile (`~/.cipherstash`). A key is automatically generated and granted access to the default keyset.

### Env vars (Production)

The four `CS_*` env vars (`CS_WORKSPACE_CRN`, `CS_CLIENT_ID`, `CS_CLIENT_KEY`, `CS_CLIENT_ACCESS_KEY`) are reserved for production deployments and CI runners. See the [authentication docs](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next#authentication) for more information.

## Example

A runnable end-to-end example lives at [`languages/typescript/examples/prisma/`](https://github.com/cipherstash/stack/tree/main/languages/typescript/examples/prisma) — bundles a docker-compose Postgres, a six-codec `User` schema, and a flow that exercises every operator category against a live ZeroKMS workspace.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-stacked-dark.svg">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-dark.svg">
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-stacked-light.svg">
    <img alt="CipherStash architecture: encryption and decryption happen in your TypeScript app; only ciphertext (EQL JSON) is stored in your PostgreSQL database. ZeroKMS issues a unique key per value, derived in your app. Plaintext and keys never reach CipherStash, and every decryption is logged for audit." width="880" src="https://raw.githubusercontent.com/cipherstash/stack/main/docs/images/architecture-light.svg">
  </picture>
</p>

Encryption happens in your application: the codecs encrypt on write and the `eql*` operators encrypt
their query operands, so only ciphertext ([EQL](https://github.com/cipherstash/encrypt-query-language)
payloads in `eql_v3_*` column domains) ever reaches Postgres. Per-value keys are issued in bulk by
[ZeroKMS](https://cipherstash.com/docs/stack/cipherstash/kms?utm_source=github&utm_medium=stack_prisma_readme),
plaintext and keys never reach CipherStash, and every decryption is logged for audit.

## Contributing

See [`DEVELOPING.md`](https://github.com/cipherstash/stack/blob/main/languages/typescript/packages/stack-prisma/DEVELOPING.md) for the source layout, the write-path lifecycle (the middleware encrypts, then the codec passes the result through), physical-column-name routing, the `bigint → Number` SDK boundary, and other runtime-side details.

## References

- 📖 [**Full docs**](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next) — column types, operator reference, security model, known limitations.
- [CipherStash EQL reference](https://cipherstash.com/docs/stack/platform/eql) — encrypted operator semantics and search-config index types.
- [`@cipherstash/stack`](https://www.npmjs.com/package/@cipherstash/stack) — encryption SDK and schema DSL.
- [Prisma 8](https://www.npmjs.com/package/prisma) — the framework this extension plugs into.

## License

MIT
