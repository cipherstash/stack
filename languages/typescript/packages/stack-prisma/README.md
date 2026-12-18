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

### Upgrading from Prisma Next 0.17

Prisma 8 stores contracts and migrations in a new format and refuses the old
one, so `@cipherstash/stack-prisma` 1.3.0 and later do not run on Prisma Next
0.17, and 1.2.x and earlier do not run on Prisma 8. Upgrade both in the same
change. PostgreSQL 15 is
the oldest version Prisma 8 supports.

1. **Before you upgrade**, deploy every pending migration to every database with
   the release you are on.
2. Upgrade `@cipherstash/stack-prisma`, `@cipherstash/stack`, `prisma` and the
   `@prisma/orm-*` packages together, and replace `prisma-next.config.ts` with
   the `prisma.config.ts` shown below.
3. Follow Prisma's own upgrade guide, one release at a time. It ships in the
   `prisma-8` agent skill (`references/upgrade-app.md`) and includes the scripts
   that rewrite your stored contracts. Its `data-type-in-contract` script asks
   for the data type of each codec that is not Prisma's. Ours follow one rule:
   codec `cipherstash/eql-v3/eql_v3_<name>@1` is data type
   `cipherstash/eql-v3-<name>`, with `-` for every `_` in the name. For example:

   ```bash
   --data-type cipherstash/eql-v3/eql_v3_text_search@1=cipherstash/eql-v3-text-search
   ```
4. Replace the vendored extension migrations, which are in the old format:

   ```bash
   rm -rf migrations/cipherstash
   prisma migration plan
   ```
5. Sign every database once, then migrate it:

   ```bash
   prisma db sign --no-advance-ref
   prisma db migrate
   ```

Encrypted values are not touched: the column domains, the payload format and the
`eql*` operators are the same.

### Upgrading from 1.0.0, 1.1.x or 1.2.x

1.0.0, 1.1.0 and 1.1.1 shipped the EQL v3 baseline migration at **eql-3.0.4**,
and 1.2.0 and 1.2.1 shipped it at **eql-3.0.6**. Later versions bake
**eql-3.1.0** into the same baseline directory
(`20260601T0100_install_eql_v3_bundle`), so its bytes — and its `migrationHash` —
changed. Migration packages are content-addressed and copied into your repo, and
the CLI's seed phase never rewrites a directory that already exists, so a
`migrations/cipherstash/` generated against any of those versions keeps the old
baseline forever.

**After upgrading, delete the vendored directory and regenerate it:**

```bash
rm -rf migrations/cipherstash
prisma migration plan
```

Your database is untouched by this: markers are keyed by invariant, so
already-applied invariants are not re-run and the only new work is the upgrade
edges the database has not yet walked. A 1.2.x database walks only the 3.1.0
edge. A 1.0.0 or 1.1.x database walks the 3.0.5, 3.0.6 and 3.1.0 edges, in that
order, so the EQL bundle is re-installed three times; the database ends on
eql-3.1.0.

Skipping this is not always fatal, which is why it is easy to miss:

| You run | With a stale `migrations/cipherstash/` |
| --- | --- |
| `prisma migration plan` | Succeeds. The stale baseline is kept silently — there is no hash mismatch, because it is intact, just old. |
| `prisma db migrate` (existing database) | Correct: applies only the upgrade edges the database has not yet walked. |
| `prisma db migrate` (fresh database) | Correct end state, but installs the stale baseline's bundle and then immediately re-installs each newer one over it. |
| `prisma db init` (fresh database) | **Fails.** From a 1.0.0 or 1.1.x space: `Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is not allowed by policy.` From a 1.2.x space: `Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is not allowed by policy.` `db init` is additive-only, and the stale baseline does not carry the newer invariants, so the planner has to reach for the data-classed upgrade edges. The message does not say so — the remedy is the `rm -rf` above. |

Note that only `prisma migration plan` copies new migration packages into
your repo. If you upgrade the package and run `prisma db migrate` or
`db init` **without** planning first, the new upgrade edges are not on disk yet and are
silently skipped — your database stays on the older bundle. Always run
`migration plan` after upgrading.

## Quick start

```prisma
// prisma/schema.prisma
// use prisma-8

capabilities {
  +postgres15
  +postgresDriver
}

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
import { defineConfig as ormConfig } from "@prisma/orm-postgres/config"
import { definePrismaConfig } from "prisma/config"

export default definePrismaConfig({
  orm: ormConfig({
    contract: "./prisma/schema.prisma",
    output: "src/prisma",
    extensions: [cipherstash],
    db: { connection: process.env["DATABASE_URL"]! },
  }),
})
```

```typescript
// src/db.ts
import "dotenv/config"
import { cipherstashFromStack } from "@cipherstash/stack-prisma/v3"
import postgres from "@prisma/orm-postgres/runtime"
import type { Contract } from "./prisma/contract.d"
import contractJson from "./prisma/contract.json" with { type: "json" }

const cipherstash = await cipherstashFromStack({ contractJson })

export const db = postgres<Contract>({
  contractJson,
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

See [`DEVELOPING.md`](https://github.com/cipherstash/stack/blob/main/languages/typescript/packages/stack-prisma/DEVELOPING.md) for the source layout, two-pass codec encode + middleware rewrite lifecycle, physical-column-name routing, the `bigint → Number` SDK boundary, and other runtime-side details.

## References

- 📖 [**Full docs**](https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next) — column types, operator reference, security model, known limitations.
- [CipherStash EQL reference](https://cipherstash.com/docs/stack/platform/eql) — encrypted operator semantics and search-config index types.
- [`@cipherstash/stack`](https://www.npmjs.com/package/@cipherstash/stack) — encryption SDK and schema DSL.
- [Prisma 8](https://www.npmjs.com/package/prisma) — the framework this extension plugs into.

## License

MIT
