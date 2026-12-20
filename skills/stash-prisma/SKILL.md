---
name: stash-prisma
description: Integrate CipherStash searchable field-level encryption with Prisma 8 using @cipherstash/stack-prisma (EQL v3). Covers the full 31-constructor catalog of domain-named encrypted column types in schema.prisma (per plaintext type × capability tier — Text/TextEq/TextOrd/TextMatch/TextSearch, Integer/Smallint/BigInt/Numeric/Real/Double × Eq/Ord, Date/Timestamp × Eq/Ord, Boolean, Json), the one-call cipherstashFromStack wiring, the runtime value envelopes (EncryptedString/Number/BigInt/Date/Boolean/Json) and decryptAll, the eql* query operators (eqlEq, eqlMatch, eqlGt, eqlBetween, eqlIn, eqlJsonContains, eqlAsc/eqlDesc, eqlJsonPathAsc/eqlJsonPathDesc), EQL bundle installation via prisma db migrate, and authentication. Use when adding encryption to a Prisma 8 project, upgrading @cipherstash/stack-prisma, choosing a column type, or querying encrypted columns.
---

# CipherStash Stack — Prisma 8 Integration

Guide for searchable field-level encryption in a **Prisma 8** app with
`@cipherstash/stack-prisma` (EQL v3), powered by `@cipherstash/stack`. You declare
encrypted columns directly in `schema.prisma`; Prisma 8's migration system
installs the EQL bundle in the same sweep that creates your tables — there is no
separate `stash eql install` step.

> `@cipherstash/stack-prisma` is **EQL v3 only** — there is no EQL v2 surface.
> Everything below is v3.

In EQL v3 every encrypted column is a **concrete Postgres domain**
(`public.eql_v3_text_search`, `public.eql_v3_double_ord`, …) whose query
capabilities are fixed by the column type you choose — there is no capability
config object. See the `stash-encryption` skill for the domain catalog and
capability semantics; this skill covers the Prisma-specific surface.

## When to Use This Skill

- Adding field-level encryption to a Prisma 8 project
- Declaring encrypted columns in `schema.prisma`
- Querying encrypted columns with the `eql*` operators
- Wiring the runtime with `cipherstashFromStack`

## Installation

```bash
npm install @cipherstash/stack @cipherstash/stack-prisma
```

The app also needs Prisma 8 itself: `prisma` (the CLI) as a dev dependency, and
`@prisma/orm-postgres` with the packages it names as peers
(`@prisma/orm-framework`, `@prisma/orm-family-sql`, `@prisma/orm-target-postgres`,
`@prisma/orm-toolchain`, `pg`, `temporal-polyfill`). Keep every `@prisma/orm-*`
package on one exact version, and use the `prisma` version whose
`@prisma/orm-toolchain` dependency is that same version. The CLI refuses to run
with `CLI.SECOND_PACKAGE_COPY` when the two differ, so always run the project's
own `prisma`, never a one-off download of it. The `prisma ...` commands below
assume your package manager's way of running an installed binary (`npx`,
`pnpm exec`, `yarn`, `bunx`).

PostgreSQL 15 or later is required. The encrypted column types are Postgres
domains in the `public` schema, and Prisma checks a column by the name Postgres
reports for its type, so keep `public` on the `search_path` of the connection
Prisma migrates with, as it is by default.

Or run `npx stash init --prisma`, which detects Prisma 8, installs both
packages pinned to the CLI release, and authenticates. It does **not** scaffold
the wiring files — Prisma 8 derives its schema from `contract.json`, so there
is no encryption-client file to generate; init prints the next steps (declare
encrypted columns, emit the contract, run the migration) instead.

## The three wiring points

### 1. Declare encrypted columns in `schema.prisma`

The column types are **domain-named** — the name encodes the query capability
(matching the `@cipherstash/stack` `types.*` catalog), not a generic primitive:

```prisma
// use prisma-8

model User {
  id            String @id
  email         cipherstash.TextSearch()  // eq + range + free-text + ORDER BY
  salary        cipherstash.DoubleOrd()   // eq + range + ORDER BY
  accountId     cipherstash.BigIntOrd()   // eq + range + ORDER BY
  birthday      cipherstash.DateOrd()     // eq + range + ORDER BY
  emailVerified cipherstash.Boolean()     // storage-only (no operators)
  preferences   cipherstash.Json()        // containment (@>)
}
```

The example shows six types; the **full catalog is 31 constructors** — one
per exposed `public.eql_v3_*` domain, derived mechanically from the domain
registry. Pick by **plaintext TypeScript type first**, then by the queries
you need:

| Plaintext (TS type) | Storage-only | Equality | Order + range | Free-text | Everything |
|---|---|---|---|---|---|
| `string` | `Text()` | `TextEq()` | `TextOrd()` | `TextMatch()` | `TextSearch()` |
| `number` (int4) | `Integer()` | `IntegerEq()` | `IntegerOrd()` | — | — |
| `number` (int2) | `Smallint()` | `SmallintEq()` | `SmallintOrd()` | — | — |
| `bigint` (int8) | `BigInt()` | `BigIntEq()` | `BigIntOrd()` | — | — |
| `number` (numeric) | `Numeric()` | `NumericEq()` | `NumericOrd()` | — | — |
| `number` (float4) | `Real()` | `RealEq()` | `RealOrd()` | — | — |
| `number` (float8) | `Double()` | `DoubleEq()` | `DoubleOrd()` | — | — |
| `Date` (date) | `Date()` | `DateEq()` | `DateOrd()` | — | — |
| `Date` (timestamp) | `Timestamp()` | `TimestampEq()` | `TimestampOrd()` | — | — |
| `boolean` | `Boolean()` | — | — | — | — |
| JSON document | `Json()` — searchable JSON: containment + JSONPath equality/range/ORDER BY | | | | |

Reading the table:

- Each constructor maps 1:1 to the domain named after it:
  `IntegerOrd()` → `eql_v3_integer_ord`, `Text()` → `eql_v3_text`, and so on
  (`Json()` → `eql_v3_json_search`).
- **Every `*Ord` domain includes equality** (equality + range + ORDER BY);
  every `*Eq` domain is equality only; the bare family name is storage-only
  (encrypt/decrypt, no operators). `TextMatch` is free-text **only** — no
  equality. `TextSearch` carries all three text capabilities.
- **The plaintext type matters as much as the capability.** Money stored as
  integer cents wants `IntegerOrd()` (JS `number`) — not `DoubleOrd()`
  (float semantics) and not `BigIntOrd()`, whose plaintext is a JS `bigint`
  and rejects `number` values.
- The `*OrdOre` variants exist in the database bundle but are deliberately
  not exposed as constructors (their btree opclass is superuser-gated — see
  `stash-indexing`).

The type is fixed at the column — there is no capability tuner. A value you
only store and decrypt can use a storage-only domain; a value you filter or
sort needs the matching `*Eq` / `*Ord` / text-search domain.

### 2. Register the extension in `prisma.config.ts`

Prisma 8 reads `prisma.config.ts`. The database package's `defineConfig` wires
the family, target, adapter, driver and PSL provider, and its result goes under
`orm`:

```typescript
import 'dotenv/config'
import cipherstash from '@cipherstash/stack-prisma/control'
import {
  defineConfig as ormConfig,
  postgres15,
  postgresDriver,
} from '@prisma/orm-postgres/config'
import { definePrismaConfig } from 'prisma/config'

export default definePrismaConfig({
  orm: ormConfig({
    contract: {
      path: './prisma/schema.prisma',
      // The oldest PostgreSQL you deploy to: postgres15 to postgres18.
      requiredCapabilities: [...postgres15, ...postgresDriver],
    },
    output: 'src/prisma',
    extensions: [cipherstash],
    db: { connection: process.env['DATABASE_URL']! },
  }),
})
```

The first line of `schema.prisma` must be `// use prisma-8`: Prisma 8 reads no
schema file without it. Name the PostgreSQL features the app needs in one place only. The config
entry above works on every Prisma 8 version this package supports. From
8.0.0-rc.29 Prisma also reads a `capabilities` block in the schema, which
`prisma orm init` writes, and refuses a contract that lists them in both
(`CONTRACT.ARGUMENT_INVALID`): keep the block or the config entry, not both.
8.0.0-rc.28 ignores the block.

Earlier previews used `prisma-next.config.ts`, the `prisma-next` command and the
`@prisma-next/*` packages. Prisma 8 uses none of them.

### 3. Wire the runtime with `cipherstashFromStack` in `src/db.ts`

```typescript
import 'dotenv/config'
import { cipherstashFromStack } from '@cipherstash/stack-prisma/v3'
import postgres from '@prisma/orm-postgres/runtime'
import { contractFromJson } from '@prisma/orm-postgres/static'
import type { Contract } from './prisma/contract.d'
import contractJson from './prisma/contract.json' with { type: 'json' }

export const contract = contractFromJson<Contract>(contractJson)

const cipherstash = await cipherstashFromStack({ contractJson })

export const db = postgres({
  contract,
  extensions: cipherstash.extensions,
  middleware: cipherstash.middleware,
})
```

`cipherstashFromStack({ contractJson })` derives the v3 encryption schemas from
the contract (one `public.eql_v3_*` domain per column), constructs the
`@cipherstash/stack` `Encryption` client from your `CS_*` env vars or local
profile, builds the SDK adapter, and returns ready-to-spread `extensions` and
`middleware`.

## Install the EQL bundle (part of your migration, not a separate step)

The extension pack contributes its own contract space at
`migrations/cipherstash/`, so the EQL bundle installs alongside your application
schema:

```bash
npx stash auth login                 # one-time, per developer
prisma contract emit
prisma migration plan --name initial
prisma db migrate                  # installs EQL bundle + your schema
```

The apply command is `prisma db migrate` (add `--yes` to skip the
confirmation prompt in CI). There is no `prisma migration apply` subcommand.

Do **not** run `stash eql install` for a Prisma 8 project — `prisma db migrate` owns EQL installation, and `stash init --prisma` skips the
standalone installer for exactly this reason. The CLI enforces this: `stash eql
install` detects a Prisma 8 project and refuses (pointing you at `prisma db migrate`) unless you pass `--force`.

### Upgrading from Prisma Next 0.17 (`@cipherstash/stack-prisma` 1.2.x and earlier)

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
   `prisma.config.ts` shown above, put `// use prisma-8` on the first line of
   `schema.prisma`, and give the client a `contract` as shown above.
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
- Step 7 depends on the EQL version in the database. Read it with
  `SELECT eql_v3.version();`.
  - **`3.0.6`** (version 1.2 of the package built the database): step 7 needs
    no change. The EQL upgrade records the indexes, installs EQL 3.1.0, and
    builds each index again from the recorded definition.
  - **`3.0.4` or `3.0.5`** (an earlier version built it): step 7 applies more
    than one EQL upgrade, and the earlier upgrades do not rebuild indexes.
    Prisma checks the database against your contract after it migrates, finds
    the indexes missing, and rolls the run back with
    `MIGRATION.SCHEMA_VERIFY_FAILED`. Nothing has changed when that happens.
    Between steps 6 and 7, open the `migration.ts` that step 6 wrote and make
    its `operations` return one `this.createIndex({...})` for each of those
    indexes. Copy each call unchanged from the migration that first created
    the index, so that it keeps its name. Then run the file with Node, as
    Prisma prints, to rewrite `ops.json`:

    ```bash
    node migrations/app/<the-directory-step-6-wrote>/migration.ts
    ```

    Prisma applies the EQL upgrades before your migration, so step 7 then
    upgrades EQL and builds the indexes in one run. These databases also apply
    two or three EQL upgrades in one transaction. PostgreSQL with default
    settings then stops with `out of shared memory`: see "Indexing encrypted
    columns" below.

For every EQL upgrade after this one, see "Indexing encrypted columns" below.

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

## Encrypting data that already exists (`stash encrypt`)

Declaring an encrypted column only covers new writes. To encrypt rows already in
a plaintext column, use the CLI's rollout lifecycle — `stash encrypt backfill`,
then switch reads, then `stash encrypt drop` (`stash-cli` and `stash-encryption`
are canonical for the sequence and its dual-write precondition).

Two things are specific to Prisma 8:

- **No encryption client file is needed.** `stash.config.ts`'s `client` option
  points at a file this integration deliberately doesn't have. `stash encrypt
  backfill` — the only command that loads it — detects a Prisma 8 project,
  reads the emitted `contract.json` (`src/prisma/`, `prisma/`, or the project
  root), and derives the schemas the same way the runtime does. So run
  `prisma contract emit` before `stash encrypt backfill`, and don't
  hand-author a bridge client file.
- **The tracking schema is created for you.** `cipherstash.cs_migrations` is
  normally created by `stash eql install`, which this integration never runs.
  `stash encrypt backfill` bootstraps it itself (idempotently), so the backfill
  user needs CREATE on the database the first time.

## Indexing encrypted columns

The adapter emits the encrypted query operators, but **no index DDL** — without
functional indexes over the `eql_v3.*` extractors, every encrypted predicate
sequential-scans. `@@index` takes an `expression`
argument, written as a `sql` literal, so the indexes are declared in `schema.prisma` next to the columns
they serve and ride the same `prisma migration plan` / `prisma db migrate` flow as everything else. Never run index DDL out-of-band.

One index per capability the column's domain carries:

```prisma
model User {
  // ... fields, including the encrypted columns ...

  // cipherstash.TextEq / TextSearch: equality
  @@index(expression: sql`eql_v3.eq_term(email)`, name: "users_email_eq", type: "btree")
  // cipherstash.*Ord / TextSearch: ordering + range (on numeric/date/timestamp
  // _ord domains this one index serves = too; TextOrd needs the eq_term index
  // above as well)
  @@index(expression: sql`eql_v3.ord_term(created_at)`, name: "users_created_at_ord", type: "btree")
  // cipherstash.TextMatch / TextSearch: free-text match
  @@index(expression: sql`eql_v3.match_term(bio)`, name: "users_bio_match", type: "gin")
  // cipherstash.Json: containment
  @@index(expression: sql`(eql_v3.to_ste_vec_query(profile)::jsonb) jsonb_path_ops`, name: "users_profile_json", type: "gin")
}
```

Three rules the interpreter enforces: an `@@index` takes exactly one of a
fields list or an `expression`; an expression index **requires `name` or
`map`** (no default name can be derived from an expression); and an `options`
argument requires `type`. A quoted string in place of the `sql` literal is
refused with `PSL_VALUE_TYPE_INCOMPATIBLE`, and the message prints the literal
to write. The expression is the entire element list
between the parens of `CREATE INDEX`, inserted verbatim — which is why the
Json recipe carries its own parens and the `jsonb_path_ops` opclass. TS-authored
contracts have the same surface: ``index({ expression: sql`…`, name })`` alongside the
column factories — and there, passing `type` makes `options` required (use
`options: {}` when you have none).

`name:` is a logical name, not the physical one: the index is created as
`<name>_<8-hex content hash>` (`users_email_eq` lands as e.g.
`users_email_eq_1a2b3c4d`), so when verifying with `EXPLAIN` or querying
`pg_indexes`, match on the prefix rather than the exact string. Changing
`name:` renames the index (`ALTER INDEX … RENAME`); it does not rebuild it. `map:` pins
the exact physical name instead — but the planner emits a drift warning
whenever `map:` is combined with an expression body, so prefer `name:` and
prefix-matching unless you must adopt an index that already exists under a
bare name.

`ANALYZE` is still part of the recipe — an expression index has no statistics
until it runs, and PSL cannot express it — so it rides a raw-SQL operation
(`rawSql` from `@prisma/orm-postgres/migration`) in the migration that
introduces the indexes:

```typescript
rawSql({
  id: 'analyze.users',
  label: 'Refresh statistics for the new expression indexes',
  operationClass: 'additive',
  target: {
    id: 'postgres',
    details: { schema: 'public', objectType: 'table', name: 'users' },
  },
  precheck: [],
  execute: [{ description: 'refresh statistics', sql: 'ANALYZE "public"."users"' }],
  postcheck: [],
})
```

`rawSql` also remains the fallback for index DDL PSL doesn't carry — with one
hard exception: **`CREATE INDEX CONCURRENTLY` cannot run through the migration
flow at all.** The runner wraps every apply in a single transaction, and
Postgres rejects `CONCURRENTLY` inside a transaction block (error `25001`), so
a `rawSql` operation carrying it fails deterministically. This rarely matters
here: under the rollout timing in `stash-indexing`, these indexes are built
while the encrypted column is new or freshly backfilled, where a plain
`CREATE INDEX` is correct. If a table is genuinely too hot for that, the
concurrent build has to happen outside the migration runner.

Everything above works as a non-superuser role (Supabase included); only the
ORE-flavour (`_ord_ore`) ordering opclass is superuser-gated. For the full
model — which domains take which index, engagement rules, `EXPLAIN`
verification, rollout timing — see the `stash-indexing` skill. For encrypted
predicates written as raw SQL rather than through the `cipherstash:*`
operators — operand casts to `eql_v3.query_*`, per-driver parameter binding —
see the `stash-postgres` skill.

**An EQL upgrade rebuilds these indexes itself.** Installing a new bundle
begins with `DROP SCHEMA IF EXISTS eql_v3 CASCADE`, and PostgreSQL drops every
index over an `eql_v3.*` function with the schema. From EQL 3.1.0, each EQL
upgrade in `@cipherstash/stack-prisma` does three things in one transaction:

1. It records every index that depends on the `eql_v3` schema.
2. It installs the new EQL version, which drops those indexes.
3. It builds each index again from the recorded definition, and runs `ANALYZE`
   on each table.

So keep the `@@index` lines in `schema.prisma`, and upgrade as usual:
`prisma contract emit`, then `prisma db migrate`. Each index keeps its name,
definition, comment, and statistics targets. The upgrade reads the indexes from
the database, so an index created by a `rawSql` operation is rebuilt too.

Three things to plan for:

- **The table is locked while the upgrade runs.** Reads and writes on a table
  with such an index wait until `prisma db migrate` finishes, and PostgreSQL
  builds each index from every row. Run the upgrade when the application is
  quiet.
- **Only ordinary indexes are rebuilt.** When another kind of object depends on
  the `eql_v3` schema (a view, a row security policy, or a generated column
  that calls an `eql_v3.*` function), the upgrade stops before it changes the
  database. The error starts with `cipherstash: the EQL upgrade stopped before
  it changed the database` and lists each object. Drop each listed object, run
  `prisma db migrate` again, and then create the object again.
- **The upgrade needs lock memory.** The EQL 3.1.0 upgrade holds about 10,800
  locks until the run commits. PostgreSQL with default settings reserves
  memory for 6,400 locks and can use spare shared memory for more. An idle
  server with default settings completed one upgrade in our test, but a busy
  server can stop the run with `out of shared memory`. A database on EQL
  `3.0.4` applies three upgrades in one run (about 30,000 locks), and a
  database on `3.0.5` applies two (about 20,400). Default settings do not
  have enough lock memory for either. PostgreSQL changes nothing when it
  stops the run. Set `max_locks_per_transaction` to `512` (the default is
  `64`), restart PostgreSQL, and run `prisma db migrate` again. The upgrades
  before EQL 3.1.0 also do not rebuild indexes: see "Upgrading from Prisma
  Next 0.17" above for the extra step.

See `stash-indexing` § "When to Create Indexes During an Encryption Rollout"
for the `EXPLAIN` check that confirms an index is used.

## Writing and reading encrypted values

At the value boundary you wrap plaintext in a **runtime envelope** (primitive-named,
distinct from the domain-named column type) and unwrap with `decryptAll` +
`.decrypt()`:

```typescript
import {
  decryptAll,
  EncryptedString, EncryptedNumber, EncryptedBigInt,
  EncryptedDate, EncryptedBoolean, EncryptedJson,
} from '@cipherstash/stack-prisma/runtime'

await db.orm.public.User.create({
  id: 'user-0',
  email: EncryptedString.from('alice@example.com'),
  salary: EncryptedNumber.from(100_000),      // DoubleOrd column
  accountId: EncryptedBigInt.from(100_000_000_001n),
  birthday: EncryptedDate.from(new Date('1990-01-01')),
  emailVerified: EncryptedBoolean.from(true),
  preferences: EncryptedJson.from({ theme: 'dark' }),
})

const rows = await db.orm.public.User.where((u) => u.email.eqlEq('alice@example.com')).all()
await decryptAll(rows)                          // batches one SDK round-trip per (table,column)
console.log(await rows[0]?.email.decrypt())     // 'alice@example.com'
```

Envelopes pair by **plaintext type**, not by column name — one envelope
covers every domain of its family: `EncryptedString` ↔ all `Text*` columns,
`EncryptedNumber` ↔ all `number` families (`Integer*`, `Smallint*`,
`Numeric*`, `Real*`, `Double*`), `EncryptedBigInt` ↔ `BigInt*`,
`EncryptedDate` ↔ `Date*` and `Timestamp*`, `EncryptedBoolean` ↔ `Boolean`,
`EncryptedJson` ↔ `Json`.

## Query operators (`eql*`)

Operators live on the encrypted column inside `.where((u) => …)` and encrypt the
search term for you — Prisma 8 never sees plaintext in a query. EQL v3 uses the
EQL-derived `eql*` vocabulary:

| Operator | Meaning | Requires |
|---|---|---|
| `eqlEq(v)` / `eqlNeq(v)` | equality / inequality | any searchable domain |
| `eqlIn(vs)` / `eqlNotIn(vs)` | membership | any searchable domain |
| `eqlMatch(term)` | free-text token match (`eql_v3.matches`) | `TextSearch` |
| `eqlGt/eqlGte/eqlLt/eqlLte(v)` | range comparison | an `*Ord` domain |
| `eqlBetween(lo,hi)` / `eqlNotBetween(lo,hi)` | range window | an `*Ord` domain |
| `eqlAsc(col)` / `eqlDesc(col)` | ORDER BY (free functions, take the column) | an `*Ord` or `TextSearch` domain |
| `eqlJsonContains(obj)` | encrypted JSON containment (`@>`) | `EncryptedJson` |
| `eqlJsonPathEq/Neq(path,v)` | exact value equality/inequality at a JSONPath | `EncryptedJson` |
| `eqlJsonPathGt/Gte/Lt/Lte(path,v)` | string/number ordering at a JSONPath | `EncryptedJson` |
| `eqlJsonPathAsc(col,path)` / `eqlJsonPathDesc(col,path)` | ORDER BY a scalar JSONPath leaf (free functions) | `EncryptedJson` |

```typescript
// range
await db.orm.public.User.where((u) => u.salary.eqlGt(100_000)).all()
// free-text
await db.orm.public.User.where((u) => u.email.eqlMatch('example.com')).all()
// between
await db.orm.public.User.where((u) => u.birthday.eqlBetween(lo, hi)).all()
// bigint membership
await db.orm.public.User.where((u) => u.accountId.eqlIn([100_000_000_001n])).all()
// encrypted JSON containment
await db.orm.public.User.where((u) => u.preferences.eqlJsonContains({ theme: 'dark' })).all()
// exact JSONPath equality (value-selector containment; GIN-indexable)
await db.orm.public.User.where((u) => u.preferences.eqlJsonPathEq('$.theme', 'dark')).all()
// JSONPath ordering (ciphertext-free selector + scalar term)
await db.orm.public.User.where((u) => u.preferences.eqlJsonPathGte('$.score', 80)).all()
// ordering
import { eqlAsc } from '@cipherstash/stack-prisma/runtime'
await db.orm.public.User.orderBy((u) => eqlAsc(u.salary)).all()

// ordering by a JSONPath leaf; missing paths follow PostgreSQL NULL ordering
import { eqlJsonPathAsc } from '@cipherstash/stack-prisma/runtime'
await db.orm.public.User.orderBy((u) => eqlJsonPathAsc(u.preferences, '$.score')).all()
```

Applying an operator its domain doesn't support (e.g. `eqlGt` on a
storage-only `EncryptedBoolean`, or `eqlMatch` on a non-text domain) is a typed
error at build time, not a runtime surprise.

## Authentication

Same credential model as the rest of Stack:

- **Local dev:** `npx stash auth login` (device-code flow; token in `~/.cipherstash`).
- **CI / production:** the four `CS_*` env vars (`CS_WORKSPACE_CRN`, `CS_CLIENT_ID`,
  `CS_CLIENT_KEY`, `CS_CLIENT_ACCESS_KEY`), minted with `stash env`. The
  `stash-auth` skill is canonical for credentials and auth strategies;
  `stash-zerokms` for keysets and what the credentials can reach.

`cipherstashFromStack` resolves `CS_*` when present, else the local profile.

## Bundling

`@cipherstash/stack` wraps a native FFI module and must be excluded from bundling
(`serverExternalPackages`, esbuild `external`, etc.) — see the `stash-encryption`
skill's bundling section. The Prisma 8 adapter is **native-only**:
`cipherstashFromStack` constructs the native `@cipherstash/stack` client, and
there is no `wasm-inline` variant of this adapter — the WASM entry is a
different client for non-Prisma edge paths (`stash-edge`), not a drop-in here.
Run Prisma 8 apps on a Node runtime where the native module loads.

## Subpath exports

| Subpath | Purpose |
|---|---|
| `@cipherstash/stack-prisma/v3` | The v3 surface: `cipherstashFromStack`, the SDK adapter, envelopes/middleware |
| `@cipherstash/stack-prisma/control` | The extension pack for `extensions: [...]` |
| `@cipherstash/stack-prisma/runtime` | Envelope classes, `decryptAll`, `eql*` operators, `EncryptedString.from()`… |
| `@cipherstash/stack-prisma/stack` | One-call setup against `@cipherstash/stack`: `cipherstashFromStack` |
| `@cipherstash/stack-prisma/column-types` | camelCase factories (`textSearch`, `bigIntOrd`, …) for **TS-authored** contracts — emits byte-identical `contract.json` to the PSL constructors |

## Gotchas

- **EQL installs via `prisma db migrate` (not `migration apply`), never `stash eql install`.**
- **Column type (schema, domain-named) ≠ runtime envelope (value, primitive-named).**
  `DoubleOrd` column ↔ `EncryptedNumber.from(...)` value.
- **Regenerate the contract** (`prisma contract emit`) after changing a
  column's encrypted type, so `cipherstashFromStack` and the migrations agree.
- **Regenerate `migrations/cipherstash/` after upgrading
  `@cipherstash/stack-prisma`**, once every existing database has migrated:
  `rm -rf migrations/cipherstash && prisma contract emit`. Skip it and a fresh
  `db init` fails with `... has class "data" which is not allowed by policy.`
- **Coming from Prisma Next 0.17, sign before you emit.** `prisma db sign` has
  to run before the first `prisma contract emit` or `prisma migration plan` on
  Prisma 8. See "Upgrading from Prisma Next 0.17" above.
- **Never log or read `~/.cipherstash`** or `.env*` credential files (see `stash-cli`).
