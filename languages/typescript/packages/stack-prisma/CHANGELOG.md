# @cipherstash/stack-prisma

## 1.4.0

### Patch Changes

- Updated dependencies [61ff5a5]
  - @cipherstash/stack@1.4.0

## 1.3.0

### Minor Changes

- ae63dcd: Move the bundled EQL v3 migrations to **eql-3.1.0**. Its install SQL changes
  the version stamp (`eql_v3.version()` returns `'3.1.0'` and the `eql_v3`
  schema comment reads `'3.1.0'`) and the ORE block comparator behind every
  ordered ORE operator and the ORE operator class. The comparator now runs a
  constant number of operations whatever two values share, closing a timing
  leak. Ordering results are unchanged for well-formed values, but a block-ORE
  text value with a malformed or mismatched-width term now raises on every
  comparison against it. Check your `_ore` text columns before migrating; see
  [U-001](../../../../packages/eql/docs/upgrading/v3.1.md#u-001-block-ore-text-comparisons-check-every-term).
  No domain, wire format or index term changes.

  The bundle also has the other SQL changes of EQL 3.1.0. The
  `@cipherstash/eql` changelog lists them. One change can affect a query. A
  comparison of an encrypted column with a query operand from another domain
  now raises. Before, that comparison returned no rows.

  The bundle is now about 3.5 MB. It was about 2.6 MB.

  Two artefacts carry the new bundle:

  - A new upgrade edge, `20261005T0000_upgrade_eql_v3_3_1_0`, carrying the
    invariant `cipherstash:upgrade-eql-v3-bundle-3.1.0-v1`. Existing databases
    re-install through it on the next `prisma contract emit` or
    `prisma migration plan`, followed by `prisma db migrate`. **`migrate` alone
    is not enough**: only emit and plan copy the new directory into your repo.
  - The baseline install migration `20260601T0100_install_eql_v3_bundle`, which
    now bakes 3.1.0 and gains a sixth op, a no-SQL carrier for the new
    invariant, so fresh databases land on 3.1.0 from the single all-additive
    genesis edge and `db init` keeps working.

  **A 1.2.x database walks one edge. A 1.0.0 or 1.1.x database walks three.**
  1.2.x shipped eql-3.0.6, so `migrate` walks only the 3.1.0 edge. 1.0.0 and
  1.1.x shipped eql-3.0.4, so `migrate` walks the 3.0.5, 3.0.6 and 3.1.0 edges in
  one transaction, re-installing the bundle three times. As with every EQL
  upgrade, each re-install opens with `DROP SCHEMA IF EXISTS eql_v3 CASCADE`:
  re-run your grant script. The 3.1.0 edge rebuilds indexes on encrypted columns
  itself. The 3.0.5 and 3.0.6 edges do not. So a database that walks three edges
  still needs the extra index step in the package README.

  **The upgrade needs lock memory.** The 3.1.0 edge holds about 10,800 locks
  until `prisma db migrate` commits, and the three-edge walk holds about 30,000.
  PostgreSQL with default settings reserves memory for 6,400. If the run stops
  with `out of shared memory`, the database is unchanged: set
  `max_locks_per_transaction` to `512`, restart PostgreSQL, and run it again.

  **Action required, including on 1.2.x: the baseline changed again.** 1.2.0
  and 1.2.1 shipped the baseline at eql-3.0.6, and this release changes those
  published bytes. 1.0.0 to 1.1.1 shipped it at eql-3.0.4. If your project has a
  `migrations/cipherstash/` directory generated against any earlier version,
  delete it and regenerate it, **after every existing database has migrated**:

  ```bash
  rm -rf migrations/cipherstash
  prisma contract emit
  ```

  This release also moves to Prisma 8, and that upgrade has an order to keep:
  sign every existing database before the first `prisma contract emit` or
  `prisma migration plan`, or Prisma can neither sign nor migrate it. Follow "Upgrading from Prisma Next
  0.17" in the package README first, and do the delete as its last step.

  Your database keeps its record of what it applied, so no migration runs twice.
  If you skip the delete, a fresh `db init` from a 1.2.x directory refuses with
  `Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is
not allowed by policy.` From a 1.0.0 or 1.1.x directory it refuses on the 3.0.5
  edge instead. See "Keeping `migrations/cipherstash/` current" in the package README.

  **Why the baseline was re-emitted rather than given a second genesis edge.**
  The 3.0.5 and 3.0.6 entries said this trade must be re-argued on adoption
  numbers at each bump. Unlike the 3.0.6 re-emit, this one changes a published
  baseline. The team chose it on these numbers: `@cipherstash/stack-prisma` had
  481 npm downloads in the 30 days to 3 October 2026, and 384 in the last 7 of
  those days, 305 of them on the 1.2.0 release day. The append-only alternative,
  a second `from: null` genesis edge, would add another permanent copy of the
  bundle. That choice was made when 3.1.0 changed only the version stamp. The
  other SQL changes came after it. They do not alter the trade, because every
  database reaches the same bundle either way.

- 29ed5a8: Move the Prisma integration from Prisma Next 0.17 to **Prisma 8** (tested on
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
    database against the contract after it migrates. An EQL upgrade drops these
    indexes, so the EQL 3.1.0 upgrade now builds them again itself: see the
    `stack-prisma-rebuild-eql-indexes` changeset.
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

### Patch Changes

- 43967d3: Two validation errors no longer quote the caller's search term: a free-text search term that is too short, and a `like`/`ilike` pattern with wildcards the encrypted search cannot honour. Each now reports the term's length instead.

  The Supabase and DynamoDB adapters' error logs now record a failure's kind instead of its full message, which could quote a plaintext value. The kind is the error class plus any known encryption error type, FFI error code or auth code it carries; anything else is left out. The DynamoDB `options.logger` hook now receives a copy of the error whose message is that description, with the same `code`. The full message is still returned to the caller and passed to `errorHandler`. `@cipherstash/stack/adapter-kit` exports the shared `describeFailure` and `likeWildcardError` helpers that produce these messages.

- 316a41d: The EQL 3.1.0 upgrade migration rebuilds the indexes on encrypted columns.

  An EQL upgrade drops the `eql_v3` schema and creates it again, and PostgreSQL
  drops every index over an `eql_v3.*` function with the schema. Prisma 8 checks
  the database against the contract after it migrates, so it refused the upgrade
  with `MIGRATION.SCHEMA_VERIFY_FAILED` while such indexes were declared.

  The upgrade now does three things in one transaction. It records every index that
  depends on the `eql_v3` schema. It installs EQL 3.1.0. It then builds each
  index again from the recorded definition. Each index keeps its name,
  definition, comment, and statistics targets.

  `stash eql upgrade` already worked this way.

  - A database that version 1.2 of this package built (EQL 3.0.6) needs no extra
    step for its indexes.
  - A database on EQL 3.0.4 or 3.0.5 still needs the extra step in the README.
    The earlier upgrade migrations are published, so they do not rebuild
    indexes.
  - The upgrade rebuilds ordinary indexes only. A view, a row security policy,
    or a generated column can also depend on the `eql_v3` schema. The upgrade
    now stops before it changes the database, and its error lists each such
    object. Before, PostgreSQL dropped those objects without a word.
  - A table with such an index is locked until `prisma db migrate` finishes.

  The README also says what to do when a database more than one EQL version
  behind stops with `out of shared memory`. The `stash-prisma` and
  `stash-indexing` skills ship in the `stash` package. Both now describe the
  new behaviour.

- Updated dependencies [ef3765b]
- Updated dependencies [b15c1ad]
- Updated dependencies [9412408]
- Updated dependencies [37bf4cf]
- Updated dependencies [e930e5b]
- Updated dependencies [0275684]
- Updated dependencies [c851db5]
- Updated dependencies [169f985]
- Updated dependencies [43967d3]
- Updated dependencies [0308090]
- Updated dependencies [fd0ee91]
- Updated dependencies [4b14ee6]
- Updated dependencies [bbb1bfa]
- Updated dependencies [20ccab3]
- Updated dependencies [ca79408]
  - @cipherstash/stack@1.3.0
  - @cipherstash/eql@3.1.0

## 1.2.1

### Patch Changes

- @cipherstash/stack@1.2.1

## 1.2.0

### Minor Changes

- ba37039: Move the bundled EQL v3 migrations to **eql-3.0.5**, which renames the SQL
  function `eql_v3.ste_vec_contains` to `eql_v3.jsonb_document_contains`.

  **The blast radius is narrower than a renamed public function suggests.** The
  `@>` / `<@` operators on `public.eql_v3_json_search` behave exactly as before,
  and so do the two function-form entry points that exist for platforms without
  operator support — `eql_v3.jsonb_contains(jsonb, jsonb)` and
  `eql_v3.jsonb_contained_by(jsonb, jsonb)` are byte-identical to 3.0.4. Those
  are what a PostgREST caller invokes, so PostgREST callers on the documented
  surface are **not** affected. The renamed function is the typed implementation
  those operators dispatch into.

  **And the old name still works.** eql-3.0.5 ships `eql_v3.ste_vec_contains` as
  a deprecated delegating alias for both overloads, so hand-written SQL naming it
  — an application query, a view, an RLS policy, or a per-function
  `GRANT EXECUTE ON FUNCTION eql_v3.ste_vec_contains(…)` — keeps resolving. The
  typed overload stays inlinable, so a function-form query through the alias
  still matches the same functional GIN index. Migrate to
  `jsonb_document_contains` when convenient; nothing forces it at upgrade time.

  **Separately — and true of every EQL upgrade, not just this one:** the install
  bundle opens with `DROP SCHEMA IF EXISTS eql_v3 CASCADE`, so applying it drops
  every object in `eql_v3` / `eql_v3_internal` and everything that depended on
  them. **Encrypted data and column types are not affected** — the storage
  domains are `public.eql_v3_*`, deliberately outside both dropped schemas, and
  their CHECK functions are re-created rather than dropped. What does not survive
  is everything else pointing into the schema, which is two actions, neither of
  them to do with the rename:

  1. **Re-run your grant script.** Every grant on every `eql_v3` /
     `eql_v3_internal` object is gone. The schema-wide form EQL documents —
     `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA eql_v3 TO app_role` — picks up
     both the new name and the alias on its own.
  2. **Recreate your functional indexes, then `ANALYZE`.** Indexes over
     `eql_v3.eq_term(…)` / `ord_term` / `match_term` / `to_ste_vec_query(…)`
     depend on the dropped schema and go with it. Nothing errors afterwards:
     encrypted predicates keep working and silently fall back to sequential
     scans. A migration runner will not redo an already-applied migration, so
     this has to be a _new_ one. The `stash-indexing` skill documents the
     mechanism ("These indexes do not survive an EQL reinstall or upgrade") and
     the `EXPLAIN` check that confirms recovery; capturing and restoring them
     automatically is tracked in
     [cipherstash/stack#918](https://github.com/cipherstash/stack/issues/918).

  Any RLS policy, view, or constraint that calls an `eql_v3` function is dropped
  by the same CASCADE and needs recreating too. **The rename itself needs no
  action — the alias makes it non-breaking.**

  Two artefacts carry the new invariant:

  - A new upgrade edge, `20260814T0000_upgrade_eql_v3_3_0_5`, carrying the
    invariant `cipherstash:upgrade-eql-v3-bundle-3.0.5-v1`. Databases already
    running an earlier bundle re-install through this edge on the next
    `prisma-next migration plan` followed by `prisma-next migrate`, exactly as
    they did for 3.0.2 and 3.0.4. **`migrate` alone is not enough** — the seed
    phase that copies a new migration package into your repo runs only from
    `migration plan`, so without it the 3.0.5 directory never reaches disk and
    `migrate` is a silent no-op that leaves the database on the older bundle.
  - The baseline install migration `20260601T0100_install_eql_v3_bundle`, which
    gains a no-SQL carrier op for the new invariant. The baseline itself bakes
    eql-3.0.6, not 3.0.5: it was re-emitted again for 3.0.6 before any release
    carried the 3.0.5 bytes (see the 3.0.6 entry). Fresh databases land on 3.0.6
    from the single all-additive genesis edge, keeping `db init` (additive-only
    policy) working.

  **Action required.** The baseline's bytes — and so its `migrationHash` — have
  changed. This is one change, shared with the 3.0.6 entry: npm never shipped
  the 3.0.5 baseline on its own. If your project already has a
  `migrations/cipherstash/` directory generated against
  `@cipherstash/stack-prisma@1.0.0`, `@1.1.0` or `@1.1.1`, delete that directory
  and re-run `prisma-next migration plan` (or `migrate`); the 1.1.0 Prisma Next
  0.17 upgrade re-anchored the same artefacts, so a space vendored against any
  of them is stale here. The seed phase regenerates
  it byte-identical to the shipped artefacts. Your database keeps its markers, so
  already-applied invariants are not re-run — the only new work is the 3.0.5 and
  3.0.6 upgrade edges.

  If you skip the delete, nothing warns you: a vendored baseline is stale but
  internally intact, so it passes every integrity check. On an existing database
  the upgrade still applies correctly; on a **fresh** one, `db init` refuses with
  `Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is
not allowed by policy.` — an error that names neither the directory nor the
  remedy. See "Upgrading from 1.0.0 or 1.1.x" in the package README.

  **Why the baseline was re-emitted rather than left frozen.** These artefacts are
  content-addressed and normally append-only: an EQL bump ships as a new upgrade
  directory and published directories are never rewritten. That rule cannot be
  followed here without a second `from: null` genesis edge, because no upgrade
  edge can ever be walked by `db init` — every upgrade edge is a self-edge, and
  the integrity checker requires a self-edge to carry a `data`-class op, which
  `db init`'s additive-only policy refuses. A fresh database must therefore
  collect every head-ref invariant from the genesis edge it walks. The
  append-only alternative would duplicate the full ~2.6 MB bundle into a new
  genesis edge on every EQL release, permanently; re-emitting was taken instead
  while 1.0.0 was two weeks old with negligible adoption, and is a decision to be
  re-argued on adoption numbers rather than repeated by default. This re-emit
  never reached npm: 1.1.0 and 1.1.1 shipped the eql-3.0.4 baseline, and the
  3.0.6 re-emit replaced these bytes before a release carried them.

- 78ab894: Move the bundled EQL v3 migrations to **eql-3.0.6**. This release changes only
  the version stamp: `eql_v3.version()` returns `'3.0.6'` and the `eql_v3` schema
  comment reads `'3.0.6'`. No function, operator, domain or index behaviour
  changes.

  Two artefacts carry the new bundle:

  - A new upgrade edge, `20261002T0000_upgrade_eql_v3_3_0_6`, carrying the
    invariant `cipherstash:upgrade-eql-v3-bundle-3.0.6-v1`. Existing databases
    re-install through it on the next `prisma-next migration plan` followed by
    `prisma-next migrate`. **`migrate` alone is not enough**: only
    `migration plan` copies the new directory into your repo.
  - The baseline install migration `20260601T0100_install_eql_v3_bundle`, which
    now bakes 3.0.6 and gains a fifth op, a no-SQL carrier for the new
    invariant, so fresh databases land on 3.0.6 from the single all-additive
    genesis edge and `db init` keeps working.

  **Upgrading a 1.0.0 or 1.1.x database installs the EQL bundle twice.** Those
  releases shipped eql-3.0.4, so `migrate` walks the 3.0.5 upgrade edge and then
  the 3.0.6 one, re-installing the ~2.6 MB bundle once for each in the same run.
  That costs time, not correctness: the database ends on 3.0.6 with every
  invariant recorded. The 3.0.5 edge is kept rather than folded into this one
  because the frozen-history guard treats every committed edge as published, and
  a database built from `main` may already have walked it and recorded its
  invariant. As with every EQL upgrade, each re-install opens with
  `DROP SCHEMA IF EXISTS eql_v3 CASCADE`: re-run your grant script, and recreate
  functional indexes and anything else depending on `eql_v3` (see the 3.0.5
  entry).

  **Action required: the one in the 3.0.5 entry, once.** npm has only ever
  shipped the eql-3.0.4 baseline (1.0.0 on 30 July, 1.1.0 on 19 August, 1.1.1 on
  20 August), so this release changes the published baseline once, not twice. If
  your project has a `migrations/cipherstash/` directory generated against any
  earlier version, delete it and re-run `prisma-next migration plan`. Your
  database keeps its markers, so already-applied invariants are not re-run. If
  you skip the delete, a fresh `db init` refuses with
  `Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is
not allowed by policy.` — see "Upgrading from 1.0.0 or 1.1.x" in the package
  README.

  **Why the baseline was re-emitted rather than given a second genesis edge.**
  In this repository the baseline was already re-emitted once, for 3.0.5, and
  that decision said the trade must be re-argued on adoption numbers at the next
  bump. This is that bump, and the trade came out the same way.
  `@cipherstash/stack-prisma` had 144 npm downloads in September 2026 (52 in the
  last week), fewer than the ~253 monthly downloads at which the 3.0.5 re-emit
  was judged a small, knowable blast radius. The 3.0.5 re-emit never reached
  npm, so what this one rewrites is unpublished. And since 3.0.6 changes only
  the version stamp, the append-only alternative, a second `from: null` genesis
  edge, would add another permanent ~2.6 MB copy of the bundle for no change in
  behaviour. Once this package has real adoption, the second genesis edge is the
  right shape.

### Patch Changes

- 4422d5c: Pin the packed `@cipherstash/eql` dependency to an exact version, closing a
  route by which an installed EQL bundle could drift ahead of the code built
  against it.

  Both packages declared `"@cipherstash/eql": "workspace:^"` under
  `dependencies`. In this workspace that resolves in-tree either way, so nothing
  in development or CI could see a difference — but the two specifiers do not
  pack the same. pnpm rewrites the protocol when it builds the tarball a customer
  actually installs:

      "workspace:^"  packs as  "^3.0.5"
      "workspace:*"  packs as  "3.0.5"

  The caret is the problem. `@cipherstash/eql` is still published from
  `cipherstash/encrypt-query-language` until the publisher repoint, so a 3.0.x can
  reach npm without passing through this repository at all — and `^3.0.5` accepts
  it. A customer installing `stash` or `@cipherstash/stack-prisma` would then get
  SQL that STORES and queries encrypted payloads at one version, while
  `@cipherstash/stack`'s v3 domain types (which EMIT those payloads) and
  `stack-prisma`'s baked migrations stayed frozen at the version this repo built
  and tested against. The two halves of EQL are released in lockstep precisely
  because that skew does not fail at install or in CI — it fails in a database.

  `workspace:*` is the only form that closes it. A literal `"3.0.5"` would be an
  exact pin too, but it is a registry pin: `pnpm run lint:eql-pins` rejects it,
  because resolving EQL from a registry rather than from this repo is the same
  drift one layer up.

  No API, behaviour or SQL changes. What changes is the dependency range in the
  published tarballs, and only in the narrowing direction — the version resolved
  today is the version that was already being resolved. Nothing needs to be done
  on upgrade.

  `@cipherstash/stack` declares the same dependency under `devDependencies` and
  is deliberately left alone: pnpm rewrites that range too, but no consumer of the
  package ever resolves it.

- c604028: Document the upgrade from 1.0.0 or 1.1.x in the package README: why
  `migrations/cipherstash/` must be deleted and regenerated, what each Prisma Next
  command does if it is not, and the exact `db init` refusal
  (`Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is
not allowed by policy.`) that a stale vendored directory produces on a fresh
  database.

  The behaviour worth knowing regardless of version: only `prisma-next migration
plan` copies new migration packages into your repo. Running `migrate` or
  `db init` after upgrading this package without planning first silently leaves
  the database on the older EQL bundle — a stale vendored directory is internally
  intact, so it passes every integrity check and nothing reports a problem.

- Updated dependencies [e52d331]
- Updated dependencies [b04ea2f]
- Updated dependencies [518abfd]
- Updated dependencies [c1bf387]
  - @cipherstash/eql@3.0.6
  - @cipherstash/stack@1.2.0

## 1.1.1

### Patch Changes

- @cipherstash/stack@1.1.1

## 1.1.0

### Minor Changes

- a2b0b45: Upgrade the Prisma Next integration to Prisma Next 0.17 (the `prisma/prisma` "Prisma 8" main line). Consuming apps must move to the 0.17 publish surface to use this release.

  This ships as a minor release rather than a major: Prisma Next itself is still pre-1.0 and every consumer of this integration is tracking a moving upstream surface, so the version number signals "upgrade deliberately" the same way the upstream 0.x line does. The changes below are still breaking for existing 0.16-based setups — read them before upgrading.

  Changes required of consumers:

  - **Dependencies**: the `@prisma-next/*` scope is retired. An application now depends on exactly one database facade — `@prisma/orm-postgres@0.17.0` — plus this extension. `@cipherstash/stack-prisma` itself builds against `@prisma/orm-framework`, `@prisma/orm-family-sql`, and `@prisma/orm-toolchain`, and declares `@prisma/orm-target-postgres` as a peer dependency.
  - **Generated imports**: the emitted `contract.d.ts` now imports this extension's types from `@cipherstash/stack-prisma/{codec-types,operation-types,runtime}` (previously the stale `@prisma-next/extension-cipherstash/*` names, which no longer resolve). Re-run `prisma-next contract emit` after upgrading.
  - **Contract and migration hashes**: 0.17 renames the contract's `extensionPacks` key to `extensions` and drops the `sha256:` prefix from every content hash, so every contract `storageHash` and `migrationHash` changes. The shipped migration set is re-anchored accordingly; consumer repos convert their checked-in `migrations/` trees with the upstream `strip-sha256-hash-prefixes` codemod and `scripts/migrate-migrations-layout.mjs` (the content-addressed `migrations/snapshots/` store replaces per-migration `end-contract.*` files). Vendored `migrations/cipherstash/` copies must be refreshed (delete and re-run `prisma-next migration plan`, or copy the shipped artefacts).
  - **Codec descriptors**: the v3 codec descriptors are now Postgres target descriptors (`nativeTypeFor` / `projectJson` via `postgresCodec`), replacing the deleted `meta.db.sql.postgres` channel, and the pack meta publishes them through `types.codecTypes.codecDescriptors` (0.17 removed `codecInstances`).
  - **Config**: in `prisma-next.config.ts` use the facade's `defineConfig` from `@prisma/orm-postgres/config` with `extensions: [cipherstash]` (`extensionPacks` fails loudly on 0.17).

  The `stash` CLI now also detects Prisma Next projects that depend on the 0.17 packages (`prisma-next` or any `@prisma/orm-*` package), and the bundled `stash-prisma` skill documents the 0.17 surface.

### Patch Changes

- a2b0b45: Ship `CHANGELOG.md` inside the published tarball. It was missing from `files`,
  so the release notes for these packages were readable on GitHub and on the npm
  web page but not in the package you actually install — which is the copy you
  have when something breaks offline, or when the repository has moved.

  `@cipherstash/stack-drizzle` and `@cipherstash/stack-supabase` gain it in the
  same release, as do the six `@cipherstash/protect-ffi-<platform>` packages.

- Updated dependencies [a2b0b45]
- Updated dependencies [a2b0b45]
- Updated dependencies [a2b0b45]
- Updated dependencies [a2b0b45]
  - @cipherstash/stack@1.1.0

## 1.0.0

### Major Changes

- ed41b93: **Breaking:** `CipherstashFromStackV3Options.encryptionConfig` — the config
  passed through to the encryption client by `cipherstashFromStack` — uses the
  v3-only `ClientConfig`. The public version-selection field has been removed, so
  forcing EQL v2 no longer type-checks:

  ```ts
  const cipherstash = await cipherstashFromStack({
    contractJson,
    encryptionConfig: {/* credentials and auth options only */},
  });
  ```

  The option never did what it looked like it did. This package is EQL v3 only,
  and `cipherstashFromStack` always builds from an all-v3 schema set, over which
  `eqlVersion: 2` is refused at setup — v2 payloads cannot satisfy the columns'
  `eql_v3_*` domains. The field promised a client it could never return.

  **Migration:** drop the `eqlVersion` field. Every other `ClientConfig` option
  (`workspaceCrn`, `clientId`, `clientKey`, `accessKey`, `authStrategy`, logging,
  …) is unchanged and still accepted.

  To read legacy EQL v2 rows, use the returned native `encryptionClient` —
  `decrypt(…)` for a single value, or the no-table `decryptModel(row)` /
  `bulkDecryptModels(rows)` form for whole models. Native decrypt is
  generation-agnostic even though all new writes are EQL v3.

- 3aff6cb: Make `Encryption` and schema authoring EQL v3-only. The client now always writes
  EQL v3, exposes the single generic `EncryptionClient<S>` type, and removes the
  legacy v2 builders, client aliases, `config.eqlVersion`, and `./client` subpath.

  Native decrypt operations continue to read stored EQL v2 payloads. DynamoDB
  legacy reads now use a v3 table descriptor with `{ storedEqlVersion: 2 }`.
  Update the Supabase and Prisma Next integrations and the bundled agent skills
  for the consolidated API.

### Minor Changes

- b7fa61f: Bake the EQL v3 install SQL into the migration artefacts at emit time,
  digest-verified against the `@cipherstash/eql` release manifest — replacing
  runtime injection, whose environment-dependent migration hashes broke consumer
  repos on every EQL version bump.

  **Why.** Prisma Next's migration framework treats migration packages as
  immutable, content-addressed artefacts: the CLI seed phase copies an
  extension's packages into the app's `migrations/cipherstash/` only when
  missing, and `db init` / `db update` apply from those on-disk files without
  loading the extension descriptor. The previous design injected the installed
  `@cipherstash/eql`'s SQL at descriptor build and recomputed the migration hash
  from it, so the migration's identity changed with the installed EQL version —
  every bump orphaned the vendored copies (`PN-MIG-5002`), and the hash could
  never detect SQL tampering because it was recomputed from whatever content was
  present.

  **Now.** Each migration's self-emit embeds the SQL read from the pinned
  `@cipherstash/eql`, refusing to emit bytes whose sha256 does not match the
  release manifest's `installSqlSha256`. One content-addressed identity flows
  from this repo's git history through the npm tarball into the consumer's
  vendored copy and the database ledger; `verifyMigrationHash` re-checks the
  bytes on every read, so editing the vendored SQL fails loudly before anything
  executes. A repo test pins the committed artefact's SQL digest to the installed
  manifest, so an EQL bump without a matching new upgrade migration fails CI.
  EQL upgrades ship as new append-only migration directories carrying fresh
  invariants (the existing `upgrade_eql_v3_3_0_2` pattern); published directories
  are never rewritten.

  **One-time exception.** This PR itself re-emits the baseline migration's bytes
  and hash (`35fc9000…` → `2c873907…`) as it moves off the runtime-injection
  scheme. That is a deliberate, one-time transition — the "never rewrite a
  published directory" invariant it introduces holds strictly for every release
  after this one, enforced by the frozen-hash CI pins.

  **Action required (rc consumers only).** If your project's
  `migrations/cipherstash/` was generated by an earlier rc, delete that directory
  and re-run `prisma-next migration plan` (or `migrate`) — the seed phase
  regenerates it byte-identical to the shipped artefacts. Databases keep their
  markers; already-applied invariants are not re-run.

- a75513b: **Breaking:** EQL v3 columns are now authored through **concrete per-domain constructors** — the constructor you choose _is_ the capability set. The legacy boolean-option surface (`EncryptedString({ equality, freeTextSearch, orderAndRange })`) is not carried into v3.

  - New per-domain constructors, one per exposed `public.eql_v3_*` domain:
    - Text: `EncryptedText` (storage), `EncryptedTextEq`, `EncryptedTextOrd` (eq + order/range), `EncryptedTextMatch` (free-text), `EncryptedTextSearch` (eq + free-text + order/range).
    - Scalars (Integer, Smallint, BigInt, Numeric, Real, Double, Date, Timestamp): `Encrypted<Fam>` (storage), `Encrypted<Fam>Eq`, `Encrypted<Fam>Ord`.
    - `EncryptedBoolean` — storage-only (`public.eql_v3_boolean`); there is no boolean equality constructor.
    - `EncryptedJson` — searchable encrypted JSONB (`public.eql_v3_json`, `ste_vec`), queried with `eqlJsonContains` (`@>` containment). Selector querying (comparing the value at a JSONPath) is tracked in #677.
  - **Impossible capability combinations have no constructor** (e.g. text equality + free-text without order/range) — they are unrepresentable, not runtime errors.
  - **BigInt is a first-class v3 family** (`EncryptedBigInt` / `EncryptedBigIntEq` / `EncryptedBigIntOrd`, JS `bigint` plaintext, backed by `public.eql_v3_bigint*`).
  - New `@cipherstash/stack-prisma/v3` entry point: `cipherstashFromStackV3({ contractJson })` builds the v3 runtime descriptor, bulk-encrypt middleware, and a stack `Encryption` client from the emitted contract.
  - Query operators use an **EQL-derived vocabulary** (`eqlEq`, `eqlNeq`, `eqlIn`, `eqlNotIn`, `eqlGt`, `eqlGte`, `eqlLt`, `eqlLte`, `eqlBetween`, `eqlNotBetween`, `eqlJsonContains`; ordering via `eqlAsc` / `eqlDesc`), lowering to the same-named `eql_v3.*` functions with operands cast to the domain's query type (`$n::eql_v3.query_<domain>`); ordering uses `eql_v3.ord_term` / `eql_v3.ord_term_ore` by the column's ordering flavour. The domains are `public.eql_v3_*`; the operator functions live in the `eql_v3` schema.
  - Free-text search is **`eqlMatch`** — fuzzy bloom token matching (`eql_v3.contains`), deliberately NOT named after SQL `ILIKE`: matching is case-insensitive, order/multiplicity-insensitive, and one-sided (may false-positive). Two guards run before encryption: SQL wildcards are normalised (leading/trailing `%` stripped; interior `%` or any `_` rejected), and needles the column's match index cannot answer (empty / below the tokenizer length) are rejected via the shared `matchNeedleError` guard. There is **no negated match operator** — negating a may-false-positive bloom test would silently drop matching rows.
  - A new baseline migration `20260601T0100_install_eql_v3_bundle` (invariant `cipherstash:install-eql-v3-bundle-v1`) installs the `public.eql_v3_*` domains and `eql_v3.*` functions from the pinned `@cipherstash/eql` release. Regenerate contracts and run migrations after changing constructors.
  - **The v3 ORM surface is fully wired end-to-end** (proven by converting `examples/prisma`):
    - The generated `contract.d.ts` type surface covers every v3 codec id: `CodecTypes` gains all 40 `cipherstash/eql-v3/*@1` entries (envelope outputs — `number`-castAs domains decode to the new `EncryptedNumber` — plus trait-accurate operator visibility), and `QueryOperationTypes` gains the `eql*` operator set, surfaced on v3 columns via type-level `cipherstash:v3-*` marker traits (the v2 `cipherstash*` methods never appear on v3 columns, and vice-versa). Storage-only domains (including `EncryptedBoolean`) surface no operator methods at the type level, matching the runtime gate.
    - The v3 runtime descriptor now presents the **pack id** (`cipherstash`) with v3's own version, so `postgres<Contract>({ extensions })` accepts contracts emitted by the cipherstash extension pack instead of failing with `RUNTIME.MISSING_EXTENSION_PACK`.
    - Every v3 codec id registers a control-plane `expandNativeType` hook that strips the `public.` qualifier — `prisma-next migration plan` now renders `CREATE TABLE` columns as bare domain names (`eql_v3_bigint_ord`), matching what introspection reports, with **no `add_search_config` ops** (v3 domains carry their own index metadata). No `onFieldEvent` is registered for v3.
    - The v3 bundle baseline migration op is reclassified `data` (it is a contract-shape-neutral self-edge; the aggregate integrity checker rejects self-edges without a data-class op), unblocking `prisma-next migration plan` / `migrate` in consuming apps.

- d6d23be: Upgrade to Prisma Next 0.14.0 (from 0.8.0). Every `@prisma-next/*` dependency is now pinned at 0.14.0; consuming apps must run Prisma Next 0.14 to use this release.

  Highlights of the upgrade:

  - The extension contract space is re-emitted in the 0.14 canonical shape: storage is namespace-enveloped (`storage.namespaces.public.entries.table`), the domain plane replaces flat `models`, and the baseline EQL-install migration is re-pinned to the new storage hash. The vendored EQL bundle SQL is unchanged byte-for-byte.
  - `deriveStackSchemas` reads the namespace-enveloped contract shape emitted by Prisma Next 0.10+.
  - The bulk-encrypt middleware accepts the widened insert/update AST value unions introduced through 0.9–0.11.
  - README examples use the namespace-qualified ORM accessors (`db.orm.public.User`) required since Prisma Next 0.14.

- b7fa61f: Upgrade the Prisma Next integration to Prisma Next 0.16.

  All `@prisma-next/*` dependencies move from `0.14.0` to `0.16.0`, in lockstep. The
  CipherStash encryption surface is unchanged — column types, envelopes, the `eql*`
  operators, `cipherstashFromStack`, and every subpath export behave exactly as before.

  **Action required in your `prisma-next.config.ts`:** Prisma Next 0.15 stopped
  materialising a placeholder namespace, so authoring a SQL contract now requires the
  target's namespace factory. Add `createNamespace` to your `prismaContract(...)` call:

  ```typescript
  import { postgresCreateNamespace } from '@prisma-next/target-postgres/types'

  contract: prismaContract('./prisma/schema.prisma', {
    output: 'src/prisma/contract.json',
    target: postgresPack,
    createNamespace: postgresCreateNamespace,
  }),
  ```

  Without it, `prisma-next contract emit` fails at runtime with `createNamespace is
not a function`. The bundled `stash-prisma` skill documents this too.

  The bundled EQL v3 baseline migration is re-emitted so its label and hash reflect
  the pinned `@cipherstash/eql` 3.0.2 (the committed artifact still said 3.0.0).

  Re-run `prisma-next contract emit` after upgrading. The regenerated
  `contract.{json,d.ts}` picks up the 0.15/0.16 shape changes — the namespace
  discriminator becomes the target-specific `'postgres-schema'` (was
  `'sql-namespace'`), emit adds the `StorageColumnTypes` / `StorageColumnInputTypes`
  maps and the `scalarList` capability marker, and foreign keys and their backing
  indexes become discrete contract entities. Your contract's `storageHash` is
  unaffected by the upgrade itself.

- 4923c0a: **Breaking (v3 authoring surface):** the EQL v3 PSL column constructors drop
  the `Encrypted` prefix to line up with the stack / Drizzle `types.*` catalog —
  the `cipherstash.` namespace already disambiguates. So
  `cipherstash.EncryptedTextSearch()` → `cipherstash.TextSearch()`,
  `cipherstash.EncryptedDoubleOrd()` → `cipherstash.DoubleOrd()`,
  `cipherstash.EncryptedBoolean()` → `cipherstash.Boolean()`, etc.

  The v3 one-call setup function is renamed `cipherstashFromStackV3` →
  `cipherstashFromStack`, the package's sole setup path.

  The camelCase TS-authoring factory exports move in lockstep:
  `encryptedTextSearch` → `textSearch`, `encryptedDoubleOrd` → `doubleOrd`, etc.
  (a property test enforces the PSL and TS names agree modulo first-letter case).

  Unchanged: the runtime value envelopes (`EncryptedString`, `EncryptedNumber`,
  `EncryptedBoolean`, …), the generated `contract.json` / codec ids, and the
  `eql*` query operators. The legacy v2 constructors are removed elsewhere in
  this release.

  The `stash-prisma` skill is updated to the new names (skills ship in the
  `stash` tarball).

- a2f80ea: Source the EQL v3 install SQL from `@cipherstash/eql` at runtime instead of
  baking it into the baseline migration.

  `@cipherstash/eql` is now a runtime dependency, pinned exact (`3.0.0`) to match
  the release `@cipherstash/stack` encodes its v3 domain **types** against — the
  two must move together, so an EQL upgrade is a coordinated version bump, not a
  float. The v3 baseline migration no longer embeds the ~1.7 MB install bundle in
  its `ops.json`: the committed op carries a placeholder, and the extension
  descriptor injects `readInstallSql()` from the installed `@cipherstash/eql` when
  it is built, and recomputes the content-addressed migration hash from the
  injected operations before Prisma Next materialises the package.

  The win over baking: bumping the pinned `@cipherstash/eql` no longer requires
  re-running the maintainer emit loop to regenerate a 1.7 MB `ops.json` — it is a
  one-line version bump plus a rebuild. This mirrors how the `stash` CLI already
  sources the v3 SQL.

  No change to user-facing behaviour: EQL still installs as part of
  `prisma-next migration apply`. Safe because the v3 baseline is an
  invariant-only self-edge — the install SQL never contributes to the
  contract-space hash. Injection matches the placeholder by value and fails loudly
  if it is absent, so a drift between the emit source and the injector can never
  silently ship an empty install.

- 2e6f032: Make `@cipherstash/stack-prisma` **EQL v3 only**. The EQL v2 surface is removed
  entirely — install path, authoring constructors, runtime codecs, and the v2
  subpath exports.

  **Why:** the v2 and v3 baselines were chained — the v3 migration edge started
  from the v2 baseline's `to` state and the head ref required both invariants — so
  the only path to head ran the v2 install first. The v2 bundle's install fails on
  managed Postgres (e.g. Supabase) where the connecting role is **not a
  superuser**, which made the adapter unusable there even for v3-only apps.
  Installing only EQL v3 (which applies fine as a non-superuser) fixes this.

  **Breaking — install path:** the EQL v2 baseline migration
  (`20260601T0000_install_eql_bundle`) is removed, and the contract now models no
  storage (the retired `eql_v2_configuration` table is gone). The v3 baseline
  (`20260601T0100_install_eql_v3_bundle`) is re-rooted as the sole invariant-only
  **genesis** edge (`from: null`); the head ref requires only
  `cipherstash:install-eql-v3-bundle-v1`. `prisma-next migration apply` now
  installs EQL v3 exclusively and works on Supabase as a non-superuser.

  **Breaking — API:** the EQL v2 authoring/runtime surface is removed:

  - `cipherstashFromStackV2`, `deriveStackSchemas`, and `createCipherstashSdk`
    (from `./stack`) — use `cipherstashFromStack` (v3).
  - The `encrypted*V2` TS column factories and the `cipherstash.Encrypted*V2` PSL
    constructors (from `./column-types`) — use the v3 domain factories/constructors
    (`text`/`textSearch`/`bigIntOrd`/… and `cipherstash.TextSearch()` etc.).
  - The v2 runtime codecs, `createCipherstashRuntimeDescriptor`, the `cipherstash*`
    query operators/helpers, and the `EncryptedDouble` envelope (from `./runtime`)
    — use the v3 runtime (`createCipherstashV3RuntimeDescriptor`,
    `bulkEncryptMiddlewareV3`, the `eql*` operators, `EncryptedNumber`). The
    version-neutral envelopes (`EncryptedString`/`BigInt`/`Boolean`/`Date`/`Json`)
    and `decryptAll` are unchanged.
  - The `./middleware` and `./migration` subpath exports are removed (the v2
    bulk-encrypt middleware and call-classes). Use `bulkEncryptMiddlewareV3` from
    `./runtime` / `./v3`.

  Apps still on the v2 surface must move to the v3 constructors and regenerate
  their contract (`prisma-next contract emit`); there is no supported EQL v2 path
  in this package anymore.

  **Also:** the "bulk-encrypt middleware not wired" diagnostic is now raised on the
  v3 write path. Encoding an unencrypted value with an SDK that has no
  `bulkEncryptMiddlewareV3(sdk)` registered against it fails fast with
  `RUNTIME.ENCODE_FAILED` and a copy-pasteable wiring snippet, instead of surfacing
  as an opaque pg-level serialise error. (The guard existed on the v2 codec; the v3
  codec had never wired it up.)

- cf2c57c: Upgrade Stack to `@cipherstash/protect-ffi` 0.30 and EQL 3.0.2.

  Prisma Next includes a versioned EQL 3.0.2 upgrade migration, so databases
  that have already recorded the original EQL v3 baseline still install the new
  domains and functions.

  Encrypted JSON now uses the `public.eql_v3_json_search` storage domain and
  `eql_v3.query_json` query domain. Drizzle selector equality uses exact,
  GIN-indexable value-selector containment, while selector range comparisons use
  a ciphertext-free path selector plus string/number query term. Prisma Next gains
  the equivalent `eqlJsonPathEq`, `eqlJsonPathNeq`, `eqlJsonPathGt`,
  `eqlJsonPathGte`, `eqlJsonPathLt`, and `eqlJsonPathLte` operators. Selector
  Selector-based `ORDER BY` is available as
  `ops.selector(column, path).asc()/desc()` in Drizzle
  and `eqlJsonPathAsc(column, path)` / `eqlJsonPathDesc(column, path)` in Prisma
  Next; both lower to `ORDER BY eql_v3.ord_term` over the selected entry.

  If you call `encryptQuery` with an explicit `queryType`, note that `steVecTerm`
  now produces a scalar JSON ordering term. It no longer means structural
  containment; use the JSON containment query type with an object or array, or
  `steVecValueSelector` with
  `{ path, value }` for exact equality at a path.

  The FFI now rejects free-text needles shorter than the configured n-gram size
  at the core query-encryption boundary, including callers that bypass adapter
  guards.

  This EQL release changes the SteVec storage format. Existing EQL v3 encrypted
  JSON rows must be re-encrypted before they can be queried with the new domain.
  The former EQL v2 JSON schema shape is not accepted by the public client because
  the old selector envelope can no longer be emitted; migrate to the v3
  `types.Json` domain. Native decrypt compatibility for stored v2 payloads is
  unchanged.

  EQL 3.0.2 requires typed query-domain operands for encrypted free-text and JSON
  operators. PostgREST cannot express those casts, so Supabase v3 fails fast for
  `matches()`, encrypted `contains()`, and `selectorEq()`/`selectorNe()` instead
  of placing a decryptable storage envelope in a GET query string that the new
  SQL surface will reject. Use the Drizzle or Prisma Next adapter, or a carefully
  scoped direct SQL/RPC path.

- d2772b0: Renamed `@cipherstash/prisma-next` to **`@cipherstash/stack-prisma`** (#842),
  matching the `@cipherstash/stack-drizzle` / `@cipherstash/stack-supabase`
  adapter naming. Only the npm name changes: the `prisma-next` CLI,
  `prisma-next.config.ts`, and the `@prisma-next/*` framework packages are the
  Prisma Next framework's own surface and keep their names. Update imports
  (`@cipherstash/prisma-next/stack` → `@cipherstash/stack-prisma/stack`, and the
  other subpaths likewise) and the `extensionPacks` import in
  `prisma-next.config.ts`.

  `stash init` and the bundled skills now install and document the new name; the
  `stash-prisma-next` skill is now `stash-prisma`.

- b7fa61f: Route v3 decoding from the EQL payload's own identifier, so encrypted columns
  decode on paths that carry no column context.

  Every EQL v3 payload carries a required `i` identifier (`{"t": "<table>", "c":
"<column>"}`), and ZeroKMS commits the cell's key to it — a payload relocated to
  a different column cannot decrypt. That makes the identifier the authoritative
  routing source, and it travels with the value rather than with the query.

  The v3 cell codec previously took its `(table, column)` routing key only from the
  SQL runtime's projected-column context, which meant two paths failed even though
  the value knew exactly where it came from:

  - **Relation `include()`** — the ORM decodes cells nested in a `json_agg` /
    `json_build_object` document through `decodeJson`, whose framework signature
    passes only the JSON value, with no column ref. This previously threw
    `decodeJson is not supported; envelopes do not round-trip through JSON`.
    Included encrypted columns now decode into ordinary envelopes that
    `decryptAll` batches alongside top-level ones.
  - **Aggregates and computed projections** — the runtime resolves no column ref
    and deliberately passes `column: undefined`, so `decode` threw. It now routes
    from the payload.

  `decode` reads the payload identifier first and falls back to the projected-column
  context for a value carrying no usable identifier (a non-v3 or malformed
  document), so existing well-routed reads are unaffected. `encodeJson` is
  unchanged: it still renders the opaque `$encrypted*` marker, and is deliberately
  not the inverse of `decodeJson` — the two serve different planes.

### Patch Changes

- 57441cc: Refresh the adapter READMEs (they ship on each package's npm page):

  - **stack-supabase**: full rewrite — the old README was a stub. Now covers the
    introspecting `encryptedSupabase(url, key)` factory, the encrypted filter
    surface (`eq`/`neq`/`in`/`match`, range, `order()` on OPE-backed columns),
    the EQL 3.0.2 PostgREST limitations, and the quick start.
  - **stack-drizzle**: fix the hero example — `ops.contains` is encrypted-JSONB
    containment (a `types.Json` column) and would throw on a text column; the
    free-text operator is `ops.matches`. The operator table no longer lists
    `contains` under free-text match.
  - **stack-prisma**: correct the encrypted-column-type catalog (domain-named
    factories across text/integer/float/numeric/date/timestamp/boolean/JSON, not
    "six types"), fix the authentication docs URL, and replace relative links
    (which 404 on npm) with absolute ones.
  - All three: add the badge header and the architecture diagram from the root
    README.

- 310bb19: `Encryption({ schemas })` now accepts any non-empty array of EQL v3 tables, not
  only an array literal.

  Previously the v3 signature required a non-empty _tuple_, so every indirect form
  was rejected at compile time even though it worked at runtime:

  ```ts
  // all of these used to fail with TS2769
  export const schemas: AnyV3Table[] = [users, orders];
  await Encryption({ schemas });

  const readonlySchemas: ReadonlyArray<AnyV3Table> = [users, orders];
  await Encryption({ schemas: readonlySchemas });

  const built: AnyV3Table[] = [];
  built.push(users);
  await Encryption({ schemas: built });
  ```

  They all compile now. `Encryption({ schemas: [] })` is still a compile error, and
  an array literal still gets full per-column typing — passing the wrong plaintext
  for a column's domain, or a table the client was not built with, is still
  rejected.

  `EncryptionClient<S>` accepts the same schema parameter, so it names the client
  for a loose `readonly AnyV3Table[]` as well as for a tuple. Code that is generic
  over its schemas — an adapter that builds a table per request, say — can write
  `EncryptionClient<readonly AnyV3Table[]>`.

  That keeps the `table` and `column` arguments checked, but not the model input:
  with the schema parameter loose there is no per-column plaintext to resolve, so
  `encryptModel` / `bulkEncryptModels` still reject an untyped
  `Record<string, unknown>` model and an adapter holding untyped rows needs a cast
  at that one boundary. Full model typing requires a concrete schema tuple.

  If you narrowed a schema array to `readonly [AnyV3Table, ...AnyV3Table[]]` to
  satisfy the old signature, that narrowing is no longer needed.

  A wrapper that is itself generic over its schemas keeps working too:

  ```ts
  async function makeClient<S extends readonly [AnyV3Table, ...AnyV3Table[]]>(
    schemas: S,
  ) {
    return await Encryption({ schemas });
  }
  ```

  Note the non-empty tuple constraint. A wrapper generic over a loose
  `readonly AnyV3Table[]` is still rejected — that type admits `readonly []`, so
  the wrapper cannot promise what `Encryption` requires. Constrain it as above, or
  take `EncryptionClient<readonly AnyV3Table[]>` as a parameter instead of
  building the client inside the generic function.

- c54f19c: Fix `prisma-next db init` failing with PN-RUN-3020 on fresh databases, and bump the pinned EQL bundle to 3.0.4.

  The cipherstash space's EQL install migration is re-emitted with `additive` operation class (it only CREATEs its own schemas/domains/functions, and the genesis edge is not a self-edge, so the integrity checker accepts it) and now bakes the eql-3.0.4 bundle while carrying the upgrade invariants, so fresh-database `db init` — including Prisma Compute preview deploys — satisfies the head ref from a single all-additive edge. A new `data`-classed 3.0.4 upgrade self-edge covers databases installed at an older bundle via `migrate`. Consumers with a vendored `migrations/cipherstash/` should delete the space directory and re-run `prisma-next migration plan` to pick up the re-emitted artefacts.

- daa25b8: `@cipherstash/stack-prisma` now versions in lockstep with the Stack release
  train (`stash`, `@cipherstash/stack`, and the other adapters) via a Changesets
  `fixed` group — `stash init` installs it pinned by exact version, so the two
  must always release together. This moves the package from its previous `0.4.x`
  line onto the shared train version; no API changes.
- b7fa61f: Fix the wrong `prisma-next migration apply` command name in the Prisma Next
  guidance. Prisma Next has no `migration apply` subcommand — the apply verb is the
  top-level `prisma-next migrate` (`migration` only has `plan`/`new`/`show`/
  `status`/`log`/`list`/`graph`/`check`). The stale name appeared in the
  `stash-prisma` and `stash-cli` skills, the `@cipherstash/stack-prisma`
  README, and — user-visibly — in `stash init --prisma-next`'s printed next-steps,
  the `stash init` flag help, and the `stash eql install` Prisma-Next refusal
  message, all of which now say `prisma-next migrate`. Surfaced by the rc.4
  skilltester run (found independently at Prisma Next 0.14.0, confirmed at 0.16.0).
- ade9707: Close the gaps found reviewing the v3-only change against #815's acceptance
  criteria.

  `config.eqlVersion` is now rejected by the type system as well as at runtime, on
  both entries. `ClientConfig.eqlVersion` and `WasmClientConfig.eqlVersion` are
  declared `?: never` rather than omitted: every other property on those types is
  optional, so excess-property checking was the only thing catching a leftover
  `eqlVersion` — and that fires on fresh object literals alone. A shared config
  const, which is the shape a v2 → v3 migration actually holds, type-checked clean
  and then threw at `Encryption()`. It is now a compile error. Both entries keep
  their runtime guard, since JS and JSON callers bypass types entirely.

  `@cipherstash/stack/wasm-inline` now rejects `config.eqlVersion` at runtime too,
  with the same message as the native entry. Previously the native factory threw
  and the WASM one accepted the field silently — the entry disagreement #815 exists
  to remove.

  The WASM entry's non-v3-table error no longer refers the reader to the native
  entry for EQL v2 authoring. Authoring v2 has been removed everywhere, so that
  referral only bought a second rejection; the message now says so and points at
  what v2 payloads are still good for — decryption, which is unchanged.

  The `Encryption` signature sketch in the `@cipherstash/stack` README carried
  `schemas: AnyV3Table[]`, understating what is accepted; it now shows both real
  overloads, including the `readonly` and non-literal array forms. The bundled
  `stash-encryption` skill regained the `./encryption` and `./adapter-kit` subpath
  rows, both of which still ship. `cipherstashFromStack`'s `encryptionConfig`
  JSDoc described `config.eqlVersion` as an escape hatch that throws over an
  all-v3 schema set; it is rejected unconditionally, and the doc now says that.

  The `stash-dynamodb` skill documented the v3 descriptor a legacy read takes but
  not that it must also be one of the tables passed to `Encryption({ schemas })`.
  The adapter forwards that descriptor to the client, which rejects a table it was
  not initialized with, so reading v2 rows for a table your current schema no
  longer declares fails. That requirement is now stated where the legacy-read
  signature is.

- Updated dependencies [31ca318]
- Updated dependencies [e155956]
- Updated dependencies [8b2551a]
- Updated dependencies [8817cfb]
- Updated dependencies [ace2a4f]
- Updated dependencies [3a0a0dc]
- Updated dependencies [5d304ec]
- Updated dependencies [d26950d]
- Updated dependencies [90c3873]
- Updated dependencies [de804c2]
- Updated dependencies [a9d430b]
- Updated dependencies [310bb19]
- Updated dependencies [c54f19c]
- Updated dependencies [66a0e02]
- Updated dependencies [cfd46ee]
- Updated dependencies [7eba32d]
- Updated dependencies [89b903f]
- Updated dependencies [229ce59]
- Updated dependencies [50c0a9c]
- Updated dependencies [63ca540]
- Updated dependencies [e297f64]
- Updated dependencies [1aa9a11]
- Updated dependencies [af2d04e]
- Updated dependencies [b8a3d20]
- Updated dependencies [a0f3b2c]
- Updated dependencies [8817cfb]
- Updated dependencies [a5fab3c]
- Updated dependencies [cf2c57c]
- Updated dependencies [04f7ac7]
- Updated dependencies [36f9988]
- Updated dependencies [c516b34]
- Updated dependencies [4d92090]
- Updated dependencies [b2f9d7a]
- Updated dependencies [f23f952]
- Updated dependencies [40ab142]
- Updated dependencies [7c7dbca]
- Updated dependencies [5411a13]
- Updated dependencies [8832d35]
- Updated dependencies [8832d35]
- Updated dependencies [ea74846]
- Updated dependencies [20cb8c3]
- Updated dependencies [57441cc]
- Updated dependencies [17393b9]
- Updated dependencies [8d31708]
- Updated dependencies [5fe9a2f]
- Updated dependencies [5d304ec]
- Updated dependencies [310bb19]
- Updated dependencies [856dcc8]
- Updated dependencies [ade9707]
- Updated dependencies [3aff6cb]
- Updated dependencies [c745db7]
- Updated dependencies [7b53141]
- Updated dependencies [b085f66]
- Updated dependencies [3a0a0dc]
- Updated dependencies [508f1d5]
- Updated dependencies [d25d100]
  - @cipherstash/stack@1.0.0

## 1.0.0-rc.4

### Minor Changes

- 2e6f032: Make `@cipherstash/prisma-next` **EQL v3 only**. The EQL v2 surface is removed
  entirely — install path, authoring constructors, runtime codecs, and the v2
  subpath exports.

  **Why:** the v2 and v3 baselines were chained — the v3 migration edge started
  from the v2 baseline's `to` state and the head ref required both invariants — so
  the only path to head ran the v2 install first. The v2 bundle's install fails on
  managed Postgres (e.g. Supabase) where the connecting role is **not a
  superuser**, which made the adapter unusable there even for v3-only apps.
  Installing only EQL v3 (which applies fine as a non-superuser) fixes this.

  **Breaking — install path:** the EQL v2 baseline migration
  (`20260601T0000_install_eql_bundle`) is removed, and the contract now models no
  storage (the retired `eql_v2_configuration` table is gone). The v3 baseline
  (`20260601T0100_install_eql_v3_bundle`) is re-rooted as the sole invariant-only
  **genesis** edge (`from: null`); the head ref requires only
  `cipherstash:install-eql-v3-bundle-v1`. `prisma-next migration apply` now
  installs EQL v3 exclusively and works on Supabase as a non-superuser.

  **Breaking — API:** the EQL v2 authoring/runtime surface is removed:

  - `cipherstashFromStackV2`, `deriveStackSchemas`, and `createCipherstashSdk`
    (from `./stack`) — use `cipherstashFromStack` (v3).
  - The `encrypted*V2` TS column factories and the `cipherstash.Encrypted*V2` PSL
    constructors (from `./column-types`) — use the v3 domain factories/constructors
    (`text`/`textSearch`/`bigIntOrd`/… and `cipherstash.TextSearch()` etc.).
  - The v2 runtime codecs, `createCipherstashRuntimeDescriptor`, the `cipherstash*`
    query operators/helpers, and the `EncryptedDouble` envelope (from `./runtime`)
    — use the v3 runtime (`createCipherstashV3RuntimeDescriptor`,
    `bulkEncryptMiddlewareV3`, the `eql*` operators, `EncryptedNumber`). The
    version-neutral envelopes (`EncryptedString`/`BigInt`/`Boolean`/`Date`/`Json`)
    and `decryptAll` are unchanged.
  - The `./middleware` and `./migration` subpath exports are removed (the v2
    bulk-encrypt middleware and call-classes). Use `bulkEncryptMiddlewareV3` from
    `./runtime` / `./v3`.

  Apps still on the v2 surface must move to the v3 constructors and regenerate
  their contract (`prisma-next contract emit`); there is no supported EQL v2 path
  in this package anymore.

  **Also:** the "bulk-encrypt middleware not wired" diagnostic is now raised on the
  v3 write path. Encoding an unencrypted value with an SDK that has no
  `bulkEncryptMiddlewareV3(sdk)` registered against it fails fast with
  `RUNTIME.ENCODE_FAILED` and a copy-pasteable wiring snippet, instead of surfacing
  as an opaque pg-level serialise error. (The guard existed on the v2 codec; the v3
  codec had never wired it up.)

- cf2c57c: Upgrade Stack to `@cipherstash/protect-ffi` 0.30 and EQL 3.0.2.

  Prisma Next includes a versioned EQL 3.0.2 upgrade migration, so databases
  that have already recorded the original EQL v3 baseline still install the new
  domains and functions.

  Encrypted JSON now uses the `public.eql_v3_json_search` storage domain and
  `eql_v3.query_json` query domain. Drizzle selector equality uses exact,
  GIN-indexable value-selector containment, while selector range comparisons use
  a ciphertext-free path selector plus string/number query term. Prisma Next gains
  the equivalent `eqlJsonPathEq`, `eqlJsonPathNeq`, `eqlJsonPathGt`,
  `eqlJsonPathGte`, `eqlJsonPathLt`, and `eqlJsonPathLte` operators. Selector
  Selector-based `ORDER BY` is available as
  `ops.selector(column, path).asc()/desc()` in Drizzle
  and `eqlJsonPathAsc(column, path)` / `eqlJsonPathDesc(column, path)` in Prisma
  Next; both lower to `ORDER BY eql_v3.ord_term` over the selected entry.

  If you call `encryptQuery` with an explicit `queryType`, note that
  `steVecTerm` now produces a scalar JSON ordering term. It no longer means
  structural containment; use the recommended `searchableJson` query type with
  an object or array for containment, or `steVecValueSelector` with
  `{ path, value }` for exact equality at a path.

  The FFI now rejects free-text needles shorter than the configured n-gram size
  at the core query-encryption boundary, including callers that bypass adapter
  guards.

  This EQL release changes the SteVec storage format. Existing EQL v3 encrypted
  JSON rows must be re-encrypted before they can be queried with the new domain.
  Legacy EQL v2 `searchableJson()` schemas are rejected during client setup
  because the old selector envelope can no longer be emitted; migrate them to the
  v3 `types.Json` domain.

  EQL 3.0.2 requires typed query-domain operands for encrypted free-text and JSON
  operators. PostgREST cannot express those casts, so Supabase v3 fails fast for
  `matches()`, encrypted `contains()`, and `selectorEq()`/`selectorNe()` instead
  of placing a decryptable storage envelope in a GET query string that the new
  SQL surface will reject. Use the Drizzle or Prisma Next adapter, or a carefully
  scoped direct SQL/RPC path.

### Patch Changes

- Updated dependencies [cf2c57c]
- Updated dependencies [508f1d5]
  - @cipherstash/stack@1.0.0-rc.4

## 1.0.0-rc.3

### Minor Changes

- a75513b: **Breaking:** EQL v3 columns are now authored through **concrete per-domain constructors** — the constructor you choose _is_ the capability set. The legacy boolean-option surface (`EncryptedString({ equality, freeTextSearch, orderAndRange })`) is not carried into v3.

  - New per-domain constructors, one per exposed `public.eql_v3_*` domain:
    - Text: `EncryptedText` (storage), `EncryptedTextEq`, `EncryptedTextOrd` (eq + order/range), `EncryptedTextMatch` (free-text), `EncryptedTextSearch` (eq + free-text + order/range).
    - Scalars (Integer, Smallint, BigInt, Numeric, Real, Double, Date, Timestamp): `Encrypted<Fam>` (storage), `Encrypted<Fam>Eq`, `Encrypted<Fam>Ord`.
    - `EncryptedBoolean` — storage-only (`public.eql_v3_boolean`); there is no boolean equality constructor.
    - `EncryptedJson` — searchable encrypted JSONB (`public.eql_v3_json`, `ste_vec`), queried with `eqlJsonContains` (`@>` containment). Selector querying (comparing the value at a JSONPath) is tracked in #677.
  - **Impossible capability combinations have no constructor** (e.g. text equality + free-text without order/range) — they are unrepresentable, not runtime errors.
  - **BigInt is a first-class v3 family** (`EncryptedBigInt` / `EncryptedBigIntEq` / `EncryptedBigIntOrd`, JS `bigint` plaintext, backed by `public.eql_v3_bigint*`).
  - Use the `*V2` constructors (`EncryptedStringV2`, `EncryptedDoubleV2`, `EncryptedBigIntV2`, `EncryptedDateV2`, `EncryptedBooleanV2`, `EncryptedJsonV2`) to keep EQL v2 columns. A client is v2 or v3 — the two runtime descriptors are never co-registered.
  - New `@cipherstash/prisma-next/v3` entry point: `cipherstashFromStackV3({ contractJson })` builds the v3 runtime descriptor, bulk-encrypt middleware, and a stack `EncryptionV3` client from the emitted contract.
  - Query operators use an **EQL-derived vocabulary** (`eqlEq`, `eqlNeq`, `eqlIn`, `eqlNotIn`, `eqlGt`, `eqlGte`, `eqlLt`, `eqlLte`, `eqlBetween`, `eqlNotBetween`, `eqlJsonContains`; ordering via `eqlAsc` / `eqlDesc`), lowering to the same-named `eql_v3.*` functions with operands cast to the domain's query type (`$n::eql_v3.query_<domain>`); ordering uses `eql_v3.ord_term` / `eql_v3.ord_term_ore` by the column's ordering flavour. The domains are `public.eql_v3_*`; the operator functions live in the `eql_v3` schema. (The v2 surface keeps its `cipherstash*` names.)
  - Free-text search is **`eqlMatch`** — fuzzy bloom token matching (`eql_v3.contains`), deliberately NOT named after SQL `ILIKE`: matching is case-insensitive, order/multiplicity-insensitive, and one-sided (may false-positive). Two guards run before encryption: SQL wildcards are normalised (leading/trailing `%` stripped; interior `%` or any `_` rejected), and needles the column's match index cannot answer (empty / below the tokenizer length) are rejected via the shared `matchNeedleError` guard. There is **no negated match operator** — negating a may-false-positive bloom test would silently drop matching rows.
  - A new baseline migration `20260601T0100_install_eql_v3_bundle` (invariant `cipherstash:install-eql-v3-bundle-v1`) installs the `public.eql_v3_*` domains and `eql_v3.*` functions from the pinned `@cipherstash/eql` release. Regenerate contracts and run migrations after changing constructors.
  - **The v3 ORM surface is fully wired end-to-end** (proven by converting `examples/prisma`):
    - The generated `contract.d.ts` type surface covers every v3 codec id: `CodecTypes` gains all 40 `cipherstash/eql-v3/*@1` entries (envelope outputs — `number`-castAs domains decode to the new `EncryptedNumber` — plus trait-accurate operator visibility), and `QueryOperationTypes` gains the `eql*` operator set, surfaced on v3 columns via type-level `cipherstash:v3-*` marker traits (the v2 `cipherstash*` methods never appear on v3 columns, and vice-versa). Storage-only domains (including `EncryptedBoolean`) surface no operator methods at the type level, matching the runtime gate.
    - The v3 runtime descriptor now presents the **pack id** (`cipherstash`) with v3's own version, so `postgres<Contract>({ extensions })` accepts contracts emitted by the cipherstash extension pack instead of failing with `RUNTIME.MISSING_EXTENSION_PACK`.
    - Every v3 codec id registers a control-plane `expandNativeType` hook that strips the `public.` qualifier — `prisma-next migration plan` now renders `CREATE TABLE` columns as bare domain names (`eql_v3_bigint_ord`), matching what introspection reports, with **no `add_search_config` ops** (v3 domains carry their own index metadata). No `onFieldEvent` is registered for v3.
    - The v3 bundle baseline migration op is reclassified `data` (it is a contract-shape-neutral self-edge; the aggregate integrity checker rejects self-edges without a data-class op), unblocking `prisma-next migration plan` / `migrate` in consuming apps.

- 4923c0a: **Breaking (v3 authoring surface):** the EQL v3 PSL column constructors drop
  the `Encrypted` prefix to line up with the stack / Drizzle `types.*` catalog —
  the `cipherstash.` namespace already disambiguates. So
  `cipherstash.EncryptedTextSearch()` → `cipherstash.TextSearch()`,
  `cipherstash.EncryptedDoubleOrd()` → `cipherstash.DoubleOrd()`,
  `cipherstash.EncryptedBoolean()` → `cipherstash.Boolean()`, etc.

  The v3 one-call setup function is renamed `cipherstashFromStackV3` →
  `cipherstashFromStack` (v3 is the default), and the existing v2 setup function
  becomes `cipherstashFromStackV2`.

  The camelCase TS-authoring factory exports move in lockstep:
  `encryptedTextSearch` → `textSearch`, `encryptedDoubleOrd` → `doubleOrd`, etc.
  (a property test enforces the PSL and TS names agree modulo first-letter case).

  Unchanged: the runtime value envelopes (`EncryptedString`, `EncryptedNumber`,
  `EncryptedBoolean`, …), the `cipherstash.*V2` legacy column constructors, the
  generated `contract.json` / codec ids, and the `eql*` query operators.

  The `stash-prisma-next` skill is updated to the new names (skills ship in the
  `stash` tarball).

- a2f80ea: Source the EQL v3 install SQL from `@cipherstash/eql` at runtime instead of
  baking it into the baseline migration.

  `@cipherstash/eql` is now a runtime dependency, pinned exact (`3.0.0`) to match
  the release `@cipherstash/stack` encodes its v3 domain **types** against — the
  two must move together, so an EQL upgrade is a coordinated version bump, not a
  float. The v3 baseline migration no longer embeds the ~1.7 MB install bundle in
  its `ops.json`: the committed op carries a placeholder, and the extension
  descriptor injects `readInstallSql()` from the installed `@cipherstash/eql` when
  it is built, and recomputes the content-addressed migration hash from the
  injected operations before Prisma Next materialises the package.

  The win over baking: bumping the pinned `@cipherstash/eql` no longer requires
  re-running the maintainer emit loop to regenerate a 1.7 MB `ops.json` — it is a
  one-line version bump plus a rebuild. This mirrors how the `stash` CLI already
  sources the v3 SQL.

  No change to user-facing behaviour: EQL still installs as part of
  `prisma-next migration apply`. Safe because the v3 baseline is an
  invariant-only self-edge — the install SQL never contributes to the
  contract-space hash. Injection matches the placeholder by value and fails loudly
  if it is absent, so a drift between the emit source and the injector can never
  silently ship an empty install.

### Patch Changes

- Updated dependencies [8b2551a]
  - @cipherstash/stack@1.0.0-rc.3

## 1.0.0-rc.2

### Patch Changes

- daa25b8: `@cipherstash/prisma-next` now versions in lockstep with the Stack release
  train (`stash`, `@cipherstash/stack`, and the other adapters) via a Changesets
  `fixed` group — `stash init` installs it pinned by exact version, so the two
  must always release together. This moves the package from its previous `0.4.x`
  line onto the shared train version; no API changes.
- Updated dependencies [b085f66]
  - @cipherstash/stack@1.0.0-rc.2

## 0.4.0-rc.1

### Patch Changes

- Updated dependencies [e297f64]
- Updated dependencies [40ab142]
- Updated dependencies [5fe9a2f]
- Updated dependencies [7b53141]
  - @cipherstash/stack@1.0.0-rc.1

## 0.4.0-rc.0

### Minor Changes

- d6d23be: Upgrade to Prisma Next 0.14.0 (from 0.8.0). Every `@prisma-next/*` dependency is now pinned at 0.14.0; consuming apps must run Prisma Next 0.14 to use this release.

  Highlights of the upgrade:

  - The extension contract space is re-emitted in the 0.14 canonical shape: storage is namespace-enveloped (`storage.namespaces.public.entries.table`), the domain plane replaces flat `models`, and the baseline EQL-install migration is re-pinned to the new storage hash. The vendored EQL bundle SQL is unchanged byte-for-byte.
  - `deriveStackSchemas` reads the namespace-enveloped contract shape emitted by Prisma Next 0.10+.
  - The bulk-encrypt middleware accepts the widened insert/update AST value unions introduced through 0.9–0.11.
  - README examples use the namespace-qualified ORM accessors (`db.orm.public.User`) required since Prisma Next 0.14.

### Patch Changes

- Updated dependencies [31ca318]
- Updated dependencies [c4787c0]
- Updated dependencies [66a0e02]
- Updated dependencies [cfd46ee]
- Updated dependencies [7eba32d]
- Updated dependencies [0ebf57e]
- Updated dependencies [d73a03c]
- Updated dependencies [89b903f]
- Updated dependencies [229ce59]
- Updated dependencies [50c0a9c]
- Updated dependencies [63ca540]
- Updated dependencies [5d23e80]
- Updated dependencies [1aa9a11]
- Updated dependencies [af2d04e]
- Updated dependencies [b8a3d20]
- Updated dependencies [a0f3b2c]
- Updated dependencies [f23f952]
- Updated dependencies [7c7dbca]
- Updated dependencies [5411a13]
- Updated dependencies [99f8b0a]
- Updated dependencies [fd33aad]
- Updated dependencies [8cd485d]
- Updated dependencies [9b65ae8]
  - @cipherstash/stack@1.0.0-rc.0

## 0.3.2

### Patch Changes

- Updated dependencies [cc62407]
- Updated dependencies [5e4f354]
- Updated dependencies [4ceefed]
- Updated dependencies [cb34d71]
- Updated dependencies [aa9c4b1]
- Updated dependencies [90d19fb]
- Updated dependencies [a5f5422]
- Updated dependencies [35b9ed6]
  - @cipherstash/stack@0.19.0

## 0.3.1

### Patch Changes

- Updated dependencies [6e7ae4e]
- Updated dependencies [712d7fa]
  - @cipherstash/stack@0.18.0

## 0.3.0

### Minor Changes

- f743fcc: Upgrade `@cipherstash/protect-ffi` to `0.23.0` and the bundled CipherStash EQL extension to `eql-2.3.1`.

  Breaking upstream changes adopted in this release:

  - **Encrypt-config schema version**: `buildEncryptConfig` now emits `{ v: 1, ... }` (was `{ v: 2, ... }`). protect-ffi `0.22.0` started validating this field and rejects any value other than `1` with the new `UNSUPPORTED_CONFIG_VERSION` error code.
  - **Storage and query payloads are now distinct types** (protect-ffi `0.23.0`): the previously-conflated `Encrypted` type splits into `Encrypted` (storage-only, `c` required) and a new `EncryptedQuery` (search terms — scalar `unique`/`match`/`ore` lookups and `ste_vec_selector` JSON path queries; no `c`). JSON containment queries (`ste_vec_term`) still return a storage-shaped `Encrypted` payload. `encryptQuery` / `encryptQueryBulk` now return `Encrypted | EncryptedQuery`, and the stack's `EncryptedSearchTerm` / `EncryptedQueryResult` unions widen to match. `decrypt` rejects query payloads at the type level. The DynamoDB `SearchTermsOperation` narrows via `'hm' in term` rather than `term.hm`.
  - **SteVec encoding default flipped**: protect-ffi's default `mode` for `ste_vec` indexes changed from `compat` to `standard`. The two encodings are not cross-compatible. Existing JSON-searchable data that was indexed under `compat` will need to be re-encrypted to be queryable. The stack adopts the new `standard` default — there is no longer a way to pin `compat` from the SDK.
  - **EQL extension bumped to `eql-2.3.1`**: the new SteVec `standard` encoding requires matching support in the database EQL extension. The CLI's bundled SQL (`packages/cli/src/sql/*.sql`) and the `@cipherstash/prisma-next` install bundle (`migrations/20260601T0000_install_eql_bundle/ops.json` + `eql-install.generated.ts`) are updated to `eql-2.3.1`. Databases installed with an older EQL extension must be reinstalled (`stash db install`) before containment / contained-by queries against SteVec columns will work. `eql-2.3.1` ships the `_encrypted_check_c` fix for SteVec storage payloads ([cipherstash/encrypt-query-language#232](https://github.com/cipherstash/encrypt-query-language/issues/232)).
  - **New error codes**: `ProtectErrorCode` (re-exported from `@cipherstash/protect-ffi`) gains `MATCH_REQUIRES_TEXT` and `UNSUPPORTED_CONFIG_VERSION`. Exhaustive switches over `ProtectErrorCode` will need additional cases.
  - **`match` index validation**: protect-ffi now rejects `match` indexes on columns whose `cast_as` is not text-family (`'text'` / `'string'`) with `MATCH_REQUIRES_TEXT`. The stack's `freeTextSearch()` builder is unaffected because it only targets string-typed columns.
  - **`Encrypted` ciphertext shape**: protect-ffi's `Encrypted` type is now a discriminated union keyed on `k` (`'ct'` for scalars, `'sv'` for SteVec). SteVec storage payloads now place the root document ciphertext at `sv[0].c`. The stack's `isEncryptedPayload` runtime check continues to work because storage payloads still carry `c` (scalar) or `sv` (SteVec). The DynamoDB helpers (`toEncryptedDynamoItem`, `SearchTermsOperation`) now narrow on `k` before reading variant-only fields.
  - **Config-validation error message wording**: error messages for config-validation failures now come from upstream `ConfigError`. `ProtectError.code` values are preserved; consumers that string-match on `err.message` for config-validation errors must update.

### Patch Changes

- Updated dependencies [f743fcc]
  - @cipherstash/stack@0.17.0

## 0.2.0

### Minor Changes

- f2aca22: Upgrade `@prisma-next/*` peer/runtime stack from `0.6.0-dev.8` to `0.8.0`.

  `@prisma-next/sql-runtime@0.8` reordered the SQL execution pipeline so the `beforeExecute` middleware chain fires _before_ `encodeParams`. `bulkEncryptMiddleware` now mutates params via `replaceValues(...)` ahead of encode, which means `CipherstashCellCodec.encode` is invoked with the wire-format string rather than the original `EncryptedEnvelopeBase`. The cell codec now short-circuits string values through unchanged; the envelope path is preserved for direct (non-runtime) callers such as the codec unit tests.

  `SqlMiddlewareContext.scope` (`"runtime" | "connection" | "transaction"`) also became required in 0.8 (was optional in 0.7); test mocks now set `scope: 'runtime'` explicitly.

### Patch Changes

- Updated dependencies [1c2fdbf]
  - @cipherstash/stack@0.16.0

## 0.1.0

### Minor Changes

- dc02d0b: Add `@cipherstash/prisma-next` — searchable application-layer encryption for Postgres with Prisma Next. The framework's migration system installs the EQL bundle in the same `prisma-next migration apply` sweep that creates the application schema; no separate `stash db install` step.

  **`@cipherstash/prisma-next` (new package, initial release)**

  - **Six encrypted column types** — `EncryptedString`, `EncryptedDouble`, `EncryptedBigInt`, `EncryptedDate`, `EncryptedBoolean`, `EncryptedJson` — declared via PSL constructors (`cipherstash.Encrypted*()`) or TS factories (`encryptedString()`, etc.).
  - **17 query operators** — 13 predicate operators surfaced as column methods (`cipherstashEq`, `cipherstashIlike`, `cipherstashGt`, `cipherstashBetween`, `cipherstashInArray`, `cipherstashJsonbPathExists`, …) and 4 free-standing helpers (`cipherstashAsc`, `cipherstashDesc`, `cipherstashJsonbPathQueryFirst`, `cipherstashJsonbGet`).
  - **Per-codec search-mode flags** (`equality`, `freeTextSearch`, `orderAndRange`, `searchableJson`) drive the EQL search-config indices the codec lifecycle hook emits at migration time. Defaults to `true` across the board.
  - **One-call setup** via `cipherstashFromStack({ contractJson })` from `@cipherstash/prisma-next/stack` — derives the stack `encryptedTable` / `encryptedColumn` schemas from `contract.json` (single source of truth, no duplicate hand-written declarations), constructs the `@cipherstash/stack` `EncryptionClient`, builds the framework-native `CipherstashSdk` adapter, and returns ready-to-spread `{ extensions, middleware, encryptionClient }` for `postgres<Contract>({...})`.
  - **Layered API** — `deriveStackSchemas(contractJson)` and `createCipherstashSdk(client, schemas)` exposed as primitives for advanced users (custom keysets, multi-tenant routing, non-stack KMS).
  - **Bulk-encrypt middleware** (`bulkEncryptMiddleware(sdk)`) coalesces every plaintext placeholder across a query into one `bulkEncrypt` SDK round-trip per `(table, column)` group. `decryptAll(rows)` does the symmetric coalescing on the read side.
  - **Misconfig diagnostic** — if the user constructs the runtime descriptor but forgets to register `bulkEncryptMiddleware(sdk)` against the same SDK, the codec's encode throws a `RUNTIME.ENCODE_FAILED` envelope with a copy-pasteable wiring snippet at the first encrypted write.
  - **Subpath exports** — `./stack`, `./control`, `./runtime`, `./middleware`, `./pack`, `./column-types`; tree-shakable along the control / runtime / middleware seams.
  - **Contributes an EQL contract space** — installs the `eql_v2` schema, `eql_v2_encrypted` composite type, `ore_*` types, EQL functions / operators / casts via the cipherstash extension's baseline migration. Runs in the same control-plane sweep as the application schema.
  - **Full docs**: https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next.

  **`stash` (new feature)**

  - **`stash init --prisma-next`** — new init provider for Prisma Next projects. Reuses `authenticate` + `resolve-database` + `install-deps` (additionally installs `@cipherstash/prisma-next`), skips `install-eql` (the framework handles it via `prisma-next migration apply`) and `build-schema` (`cipherstashFromStack` derives schemas from the contract — no hand-written encryption client file). Detected automatically when a `prisma-next.config.*` or `@cipherstash/prisma-next` dependency is present in the project.
  - **`detectPrismaNext(cwd)`** — new export from `commands/db/detect.ts` mirroring the existing `detectDrizzle` / `detectSupabase` helpers.
