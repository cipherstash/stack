#!/usr/bin/env -S node
/**
 * CipherStash v3 baseline migration — install the EQL v3 bundle.
 *
 * The install SQL IS baked into `ops.json`, embedded by this self-emit
 * script from the installed `@cipherstash/eql` and verified against the
 * release manifest's `installSqlSha256` before emission (see
 * `../../src/migration/eql-bundle-v3.ts` for the full rationale: the
 * framework treats migration packages as immutable-by-dirName and applies
 * them from disk without the descriptor, so the artefact's bytes ARE the
 * migration). The bundle creates the 40 `public.eql_v3_*` storage domains,
 * the `eql_v3` operator-function schema (`eql_v3.eq`, `eql_v3.ord_term`, …),
 * the `eql_v3.query_*` operand domains, and the `eql_v3_internal` helper
 * schema.
 *
 * This is the genesis migration of the cipherstash contract space (the
 * package is EQL v3 only), and it is an **invariant-only genesis edge**:
 * the v3 bundle declares no contract-space storage (no config table),
 * so `describe()` returns `from: null → to: <the empty-storage hash>`.
 * The edge exists to carry the `cipherstash:install-eql-v3-bundle-v1`
 * invariant: the apply-path planner (`findPathWithInvariants`) walks it
 * when the head ref requires that invariant.
 *
 * PUBLISHED — DO NOT RE-EMIT. This package's bytes are content-addressed
 * into consumer repos; a re-emit that changes them orphans every vendored
 * copy. An EQL version bump ships as a NEW upgrade migration directory
 * (see `20260720T0000_upgrade_eql_v3_3_0_2`), never as an edit here.
 *
 * FOUR authorized re-emits have happened, and one rewrite by Prisma's
 * upgrade scripts, all recorded here in full:
 *
 *   1. Pre-GA, on the 1.0 release branch: the install op was reclassified
 *      `data` → `additive`, the baked bundle was bumped to eql-3.0.4, and
 *      a no-SQL carrier op per upgrade invariant (3.0.2 and 3.0.4) was
 *      added so fresh-database `db init` passes its additive-only policy.
 *   2. For eql-3.0.5, after 1.0.0: the baked bundle moved to eql-3.0.5 and
 *      a third carrier op was added for its invariant. Unlike (1) this
 *      rewrites a GA-published artefact, and it was taken deliberately: at
 *      14 days and negligible adoption the blast radius was small and
 *      knowable, where the append-only alternative (a second `from: null`
 *      genesis edge carrying every invariant) would have added ~5 MB of
 *      duplicated bundle SQL to the tarball per EQL patch, permanently.
 *      It never reached npm: 1.1.0 and 1.1.1 ship the eql-3.0.4 baseline
 *      (`1030654387…`), and the 3.0.5 bytes (`bad30c9b…`) existed only on
 *      main, from 21 August 2026.
 *   3. For eql-3.0.6: the baked bundle moved to eql-3.0.6 and a fourth
 *      carrier op was added for its invariant. What it rewrote, (2), was
 *      unpublished, so this is NOT a second break of a published artefact:
 *      npm consumers see (2) and (3) as one change, `1030654387…` → the
 *      current hash, in the release that first ships both upgrade edges.
 *      It still re-pins a frozen digest, so the trade (2) said must be
 *      re-argued was re-argued: stack-prisma had 144 npm downloads in
 *      September 2026 (52 in the last week), fewer than the ~253/month at
 *      which (2) was judged a small, knowable blast radius; and 3.0.6
 *      changes only the version stamp, so a second genesis edge would add
 *      another permanent ~2.6 MB copy of the bundle for no change in
 *      behaviour. A database on eql-3.0.4 now upgrades through the 3.0.5
 *      AND 3.0.6 self-edges, installing the bundle twice — a time cost,
 *      not a correctness problem. The 3.0.5 edge is kept because the
 *      frozen-history guard treats committed edges as published, and a
 *      database built from main may already have walked it.
 *   4. For eql-3.1.0: the baked bundle moved to eql-3.1.0 and a fifth
 *      carrier op was added for its invariant. Unlike (3), this rewrites a
 *      PUBLISHED baseline: 1.2.0 and 1.2.1 (2 October 2026) ship the (3)
 *      bytes, `2fdc7caf…`. Re-argued on the numbers (2) asked for:
 *      stack-prisma had 481 npm downloads in the 30 days to 3 October 2026
 *      (384 in the last week, 305 on the 1.2.0 release day), against the
 *      ~253/month at which (2) was judged small and knowable. The team
 *      chose the re-emit on those numbers, when 3.1.0's SQL changed only
 *      the version stamp, so a second genesis edge would again have added
 *      a permanent ~2.6 MB bundle copy for no change in behaviour. Before
 *      3.1.0 shipped, its SQL also took the constant-operation ORE block
 *      comparator, and both 3.1.0 directories were re-emitted unpublished
 *      to bake it (`f92f5be5…` → the current hash). A 1.2.x database walks
 *      the 3.1.0 self-edge only; a 1.0.0 / 1.1.x one walks 3.0.5, 3.0.6
 *      and 3.1.0.
 *   5. For Prisma 8, and NOT a re-emit: the baked bundle and its
 *      `installSqlSha256` did not move. Prisma 8 reads none of the files
 *      Prisma Next 0.17 stored, so Prisma's own extension upgrade scripts
 *      rewrote this directory and the five upgrade directories into its
 *      format, and the contract was then emitted on Prisma 8. Every
 *      `migrationHash` changed with it (this one `cd203837…` → the current
 *      hash), since the hash covers the stored envelope. The same scripts,
 *      run by a consumer as Prisma's upgrade guide directs, turn the
 *      published 1.1.x and 1.2.x directories into the Prisma 8 form of
 *      what those releases shipped, which is how a vendored copy and a
 *      database's record of it stay in step. That was checked by running
 *      them; nothing in CI repeats the run.
 *
 * Every re-emit changed the `migrationHash` and the baked
 * `installSqlSha256`. To pick up a re-emitted install migration, a consumer
 * deletes `migrations/cipherstash/` and runs `prisma contract emit`, once
 * every existing database has migrated; databases keep their record of the
 * invariants they applied, so none is re-run. A project coming from Prisma
 * Next 0.17 follows "Upgrading from Prisma Next 0.17" in the README first:
 * it has to sign each database before its first emit.
 *
 * No re-emit moved `createdAt`, and none should have. It reads like
 * provenance — new bytes under a July timestamp looks like an oversight, and
 * has been raised as one — but it is the PRIMARY TIE-BREAK KEY in the
 * migrator's neighbour ordering (`createdAt → to → migrationHash`, see
 * `findPath` / `findPathWithInvariants`). Re-emitting the same logical
 * migration must not shift its position in the graph, so the field stays put
 * and the re-emit record above is where the provenance actually lives. Pinned
 * explicitly in `test/v3/migration-v3.test.ts` so a future re-emit cannot move
 * it under cover of a re-pinned digest.
 *
 * The append-only rule is the default. Re-emitting again is a decision to
 * be argued on adoption numbers at the next bump, not a routine step of an
 * EQL bump: once this package has real consumers, the second genesis edge
 * is the correct shape and the size cost is the price of not orphaning
 * them.
 *
 * Authoring loop (pre-publication only): hand-edit, then re-emit
 * `ops.json` / `migration.json` via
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
        // The full ~1.7 MB install SQL, read from the installed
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
