#!/usr/bin/env -S node
/**
 * CipherStash v3 baseline migration: installs the bundle for EQL (Encrypt
 * Query Language) v3.
 *
 * Running this script emits the migration: it writes `ops.json` and
 * `migration.json`. `ops.json` contains the full install SQL, read from the
 * installed `@cipherstash/eql`. Before the script emits, it checks the SQL
 * against the `installSqlSha256` in the release manifest.
 *
 * The SQL is embedded because the bytes of the artefact are the migration.
 * The framework treats a migration package as immutable by directory name.
 * The framework also applies a package from disk, without the descriptor.
 * `../../src/migration/eql-bundle-v3.ts` gives the full reasons.
 *
 * The bundle creates the 40 `public.eql_v3_*` storage domains and the
 * `eql_v3.query_*` operand domains. The bundle also creates the `eql_v3`
 * schema of operator functions, such as `eql_v3.eq` and `eql_v3.ord_term`,
 * and the `eql_v3_internal` helper schema.
 *
 * This migration is the genesis migration of the cipherstash contract
 * space: the first one. The package is EQL v3 only. In the migration graph,
 * this migration is an **invariant-only genesis edge**. The v3 bundle
 * declares no storage in the contract space (no config table). So
 * `describe()` returns `from: null` and a `to` that is the hash of empty
 * storage.
 *
 * The edge exists to provide the `cipherstash:install-eql-v3-bundle-v1`
 * invariant. When the head ref requires that invariant, the apply-path
 * planner (`findPathWithInvariants`) follows this edge.
 *
 * This migration is published, so do not re-emit it. Each consumer
 * repository contains a copy of this package's files (a vendored copy),
 * identified by the hash of its bytes. If a re-emit changes the bytes, no
 * vendored copy matches the package any more. Publish a new EQL version as
 * a new upgrade migration directory (see
 * `20260720T0000_upgrade_eql_v3_3_0_2`), never as an edit here.
 *
 * So far there have been five authorised re-emits, and one rewrite by
 * Prisma's upgrade scripts. This list records all six in full:
 *
 *   1. The first re-emit was before general availability (GA), on the 1.0
 *      release branch. The re-emit changed the class of the install
 *      operation (op) from `data` to `additive`, and moved the embedded
 *      bundle to eql-3.0.4. The re-emit also added one carrier op for each
 *      upgrade invariant (3.0.2 and 3.0.4). A carrier op has no SQL and
 *      only declares its invariant. With the carrier ops, `db init` on a
 *      new database passes its additive-only policy.
 *   2. The second re-emit was for eql-3.0.5, after 1.0.0. The embedded
 *      bundle moved to eql-3.0.5, with a third carrier op for its
 *      invariant. Unlike (1), this re-emit deliberately rewrote an
 *      artefact published at GA. Version 1.0.0 was 14 days old with
 *      negligible adoption, so the set of affected consumers was small and
 *      knowable.
 *
 *      The append-only alternative was a second `from: null` genesis edge
 *      with every invariant. For each EQL patch, that edge would have
 *      added about 5 MB of duplicated bundle SQL to the tarball,
 *      permanently.
 *
 *      This re-emit never reached npm. Versions 1.1.0 and 1.1.1 contain
 *      the eql-3.0.4 baseline (`1030654387…`). The 3.0.5 bytes
 *      (`bad30c9b…`) existed only on main, from 21 August 2026.
 *   3. The third re-emit was for eql-3.0.6. The embedded bundle moved to
 *      eql-3.0.6, with a fourth carrier op for its invariant. This re-emit
 *      rewrote only the unpublished bytes of (2), so it did not break a
 *      published artefact a second time. Consumers on npm get (2) and (3)
 *      as one change, from `1030654387…` to `2fdc7caf…`, in the first
 *      release with both upgrade edges.
 *
 *      This re-emit still changed a pinned digest, so the team argued the
 *      trade-off again, as (2) required. `stack-prisma` had 144 npm
 *      downloads in September 2026, 52 of them in the last week. That is
 *      fewer than about 253 a month, the level at which (2) was judged
 *      small and knowable. Also, 3.0.6 changes only the version stamp. So
 *      a second genesis edge would add another permanent copy of the
 *      bundle, about 2.6 MB, for no change in behaviour.
 *
 *      A database on eql-3.0.4 now upgrades through both the 3.0.5 and the
 *      3.0.6 self-edges, so it installs the bundle twice. That costs time,
 *      but the result is correct. The 3.0.5 edge stays because the
 *      frozen-history guard treats committed edges as published. Also, a
 *      database built from main may already have applied that edge.
 *   4. The fourth re-emit was for eql-3.1.0. The embedded bundle moved to
 *      eql-3.1.0, with a fifth carrier op for its invariant. Unlike (3),
 *      this re-emit rewrote a published baseline. Versions 1.2.0 and 1.2.1
 *      (2 October 2026) contain the (3) bytes, `2fdc7caf…`.
 *
 *      The team argued the trade-off again, on the numbers (2) asked for.
 *      `stack-prisma` had 481 npm downloads in the 30 days to 3 October
 *      2026. Of those, 384 were in the last week and 305 on the day 1.2.0
 *      was released. Compare that with about 253 a month, the level at
 *      which (2) was judged small and knowable. The team chose the re-emit
 *      on those numbers.
 *
 *      At the time of that choice, the SQL of 3.1.0 changed only the
 *      version stamp. So a second genesis edge would again have added a
 *      permanent copy of the bundle, about 2.6 MB, for no change in
 *      behaviour. Before 3.1.0 was released, its SQL also changed to
 *      include the constant-operation block comparator for ORE
 *      (order-revealing encryption). To embed that comparator, both 3.1.0
 *      directories were re-emitted while still unpublished (from
 *      `f92f5be5…` to `cd203837…`).
 *
 *      A 1.2.x database applies only the 3.1.0 self-edge. A 1.0.0 or 1.1.x
 *      database applies 3.0.5, 3.0.6, and 3.1.0.
 *   5. The fifth change, for Prisma 8, was not a re-emit. The embedded
 *      bundle and its `installSqlSha256` did not change. Prisma 8 reads
 *      none of the files that Prisma Next 0.17 stored. So Prisma's own
 *      extension upgrade scripts rewrote this directory and the five
 *      upgrade directories into the Prisma 8 format. The contract was then
 *      emitted on Prisma 8.
 *
 *      Every `migrationHash` changed in that rewrite, because the hash
 *      covers the stored envelope. This one changed from `cd203837…` to
 *      `74443423…`.
 *
 *      A consumer runs the same scripts, as Prisma's upgrade guide directs.
 *      The scripts turn the published 1.1.x and 1.2.x directories into the
 *      Prisma 8 form of what those releases contained. So a vendored copy
 *      still matches the record of that copy in a database. A run of the
 *      scripts confirmed this. Nothing in CI repeats that run.
 *   6. The fifth re-emit was also for eql-3.1.0, before its release. More
 *      EQL changes had merged after (4). The bundle now has about 1,060
 *      more functions. Each one raises when a query operand is from
 *      another domain. The comparison functions now name the schema of
 *      their operator.
 *
 *      Encrypted JSON arrays also got fixes. The bundle grew from about
 *      2.6 MB to about 3.5 MB.
 *
 *      Both 3.1.0 directories were emitted again, from the bundle on the
 *      Version Packages branch. The embedded `installSqlSha256` changed
 *      from `c9404de3…` to `fd5f49b8…`. This hash changed from `74443423…`
 *      to the current hash. No published bytes changed, because (4) never
 *      reached npm.
 *
 * Every re-emit changed the `migrationHash` and the embedded
 * `installSqlSha256`. To get a re-emitted install migration, a consumer
 * first migrates every existing database. The consumer then deletes
 * `migrations/cipherstash/` and runs `prisma contract emit`. Each database
 * keeps its record of the invariants it applied, so no invariant runs
 * again.
 *
 * A project that comes from Prisma Next 0.17 first follows "Upgrading from
 * Prisma Next 0.17" in the README. That project must sign each database
 * before its first emit.
 *
 * No re-emit changed `createdAt`, and none should have. The field looks
 * like provenance, so new bytes under a July timestamp look like an
 * oversight. That has been raised as an oversight before. But `createdAt`
 * is the primary tie-break key when the migrator orders neighbours:
 * `createdAt`, then `to`, then `migrationHash` (see `findPath` and
 * `findPathWithInvariants`).
 *
 * A re-emit of the same logical migration must not change its position in
 * the graph. So `createdAt` keeps its value, and the list of re-emits above
 * records the provenance. `test/v3/migration-v3.test.ts` pins `createdAt`
 * explicitly. A future re-emit therefore cannot change `createdAt`
 * unnoticed while it re-pins a digest.
 *
 * The append-only rule is the default. Another re-emit is not a routine
 * step of a new EQL version. At the next version, argue for or against a
 * re-emit from the adoption numbers. Once this package has real consumers,
 * the second genesis edge is the correct form. The larger tarball is then
 * the cost of keeping every vendored copy matched to the package.
 *
 * Use these authoring steps before publication only. Edit this file by
 * hand, then re-emit `ops.json` and `migration.json` with
 * `pnpm exec tsx migrations/20260601T0100_install_eql_v3_bundle/migration.ts`.
 */
import {
  Migration,
  MigrationCLI,
  rawSql,
} from '@prisma/orm-target-postgres/target/migration'
import { CIPHERSTASH_V3_INVARIANTS } from '../../src/extension-metadata/constants-v3'
import {
  readVerifiedInstallSql,
  releaseManifest,
} from '../../src/migration/eql-bundle-v3'

const INSTALL_LABEL = `Install EQL v3 bundle (eql-${releaseManifest.eqlVersion}: public.eql_v3_* domains + eql_v3.* functions)`

export default class M extends Migration {
  override describe() {
    return {
      from: null,
      to: '64d4b64f45a5eed5da75f456d92729b2412d5c23b7d6f01bafaa8bdb542016de',
    }
  }

  override get operations() {
    return [
      rawSql({
        id: 'cipherstash.install-eql-v3-bundle',
        label: INSTALL_LABEL,
        // `additive` (previously `data`): the bundle only CREATEs new
        // objects — the `public.eql_v3_*` domains, the `eql_v3` /
        // `eql_v3_internal` schemas and their functions — and touches no
        // user data, so along the axis migration POLICIES classify
        // (can this op damage existing data?) `additive` is the truthful
        // answer. The practical stake: `db init` enforces an
        // additive-only policy, and a `data` class here made every
        // fresh-database init (e.g. Prisma Compute preview deploys)
        // fail with PN-RUN-3020.
        //
        // The earlier `data` classification existed to satisfy the
        // aggregate integrity checker's no-op self-edge rule
        // (`sameSourceAndTarget`) — but that rule only fires when
        // `from === to`, and this genesis edge runs `from: null` → the
        // empty-storage hash, which the checker does NOT treat as a
        // self-edge. Verified against `migration-tools`
        // `check-integrity.ts` 0.16.0. (The 3.0.2 upgrade edge IS a true
        // self-edge and keeps its `data` class for exactly that rule.)
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.installBundle,
        target: { id: 'postgres' },
        precheck: [],
        // The full install SQL, about 3.5 MB, read from the installed
        // `@cipherstash/eql` and digest-verified against its release
        // manifest at emit time. Baked so the migration hash covers the
        // exact bytes every consumer's apply will execute.
        execute: [
          { description: INSTALL_LABEL, sql: readVerifiedInstallSql() },
        ],
        postcheck: [
          {
            description: 'verify the "eql_v3" operator schema exists',
            sql: "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'eql_v3')",
          },
          {
            // The storage domains live in `public` (not `eql_v3`) — by
            // design, mirroring the v2 `public.eql_v2_encrypted`
            // rationale: customer data columns declared against the
            // domains must survive a `DROP SCHEMA eql_v3 CASCADE`
            // re-install of the operator functions without losing the
            // columns.
            description:
              'verify the concrete domain "public.eql_v3_text_search" exists',
            sql: "SELECT to_regtype('public.eql_v3_text_search') IS NOT NULL",
          },
          {
            description: 'verify the eql_v3.eq operator function exists',
            sql: "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'eql_v3' AND p.proname = 'eq')",
          },
        ],
      }),
      // Invariant carrier: the install op above already ships the pinned
      // release's bundle (eql-3.1.0 — `readVerifiedInstallSql()` is digest-
      // verified against the installed manifest), so a fresh database that
      // walks this genesis edge IS at the pinned release — a superset of
      // every earlier v3 surface, so the 3.0.2 invariant is honestly
      // satisfied too. Declaring the upgrade invariants here
      // lets the shortest-path planner (`computeExtensionSpaceApplyPath` /
      // `findPathWithDecision`) satisfy the head ref from this single
      // all-additive edge, so fresh-database `db init` (additive-only
      // policy) never needs to walk the `data`-classed upgrade self-edges.
      // Databases installed at an older bundle still reach the pinned
      // release through those upgrade edges via `migrate`, whose policy
      // allows all classes.
      rawSql({
        id: 'cipherstash.install-provides-eql-v3-3-0-2',
        label:
          'EQL 3.0.2 invariant — provided by the install bundle above (no additional SQL)',
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
        target: { id: 'postgres' },
        precheck: [],
        execute: [],
        postcheck: [
          {
            description:
              'verify the eql_v3 operator schema exists (the bundle was installed by the preceding op)',
            sql: "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'eql_v3')",
          },
        ],
      }),
      rawSql({
        id: 'cipherstash.install-provides-eql-v3-3-0-4',
        label:
          'EQL 3.0.4 invariant — provided by the install bundle above (no additional SQL)',
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
        target: { id: 'postgres' },
        precheck: [],
        execute: [],
        postcheck: [
          {
            description: `verify eql_v3.version() reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT eql_v3.version() = '${releaseManifest.eqlVersion}'`,
          },
        ],
      }),
      // The install op above satisfies this invariant on the same terms as
      // the two carriers before it (it bakes a release >= 3.0.5). The
      // postcheck is identical to 3.0.4's by construction — both interpolate
      // the emit-time `releaseManifest.eqlVersion`, and one bundle satisfies
      // every invariant up to its own version.
      rawSql({
        id: 'cipherstash.install-provides-eql-v3-3-0-5',
        label:
          'EQL 3.0.5 invariant — provided by the install bundle above (no additional SQL)',
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
        target: { id: 'postgres' },
        precheck: [],
        execute: [],
        postcheck: [
          {
            description: `verify eql_v3.version() reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT eql_v3.version() = '${releaseManifest.eqlVersion}'`,
          },
        ],
      }),
      // Same terms as the 3.0.5 carrier (the bundle above is >= 3.0.6).
      rawSql({
        id: 'cipherstash.install-provides-eql-v3-3-0-6',
        label:
          'EQL 3.0.6 invariant — provided by the install bundle above (no additional SQL)',
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
        target: { id: 'postgres' },
        precheck: [],
        execute: [],
        postcheck: [
          {
            description: `verify eql_v3.version() reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT eql_v3.version() = '${releaseManifest.eqlVersion}'`,
          },
        ],
      }),
      // The pinned release IS 3.1.0; same terms as the 3.0.5 carrier.
      rawSql({
        id: 'cipherstash.install-provides-eql-v3-3-1-0',
        label:
          'EQL 3.1.0 invariant — provided by the install bundle above (no additional SQL)',
        operationClass: 'additive',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
        target: { id: 'postgres' },
        precheck: [],
        execute: [],
        postcheck: [
          {
            description: `verify eql_v3.version() reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT eql_v3.version() = '${releaseManifest.eqlVersion}'`,
          },
        ],
      }),
    ]
  }
}

MigrationCLI.run(import.meta.url, M)
