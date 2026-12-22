#!/usr/bin/env -S node
/**
 * Upgrade an existing EQL v3 installation to the pinned 3.1.0 bundle.
 *
 * 3.1.0's install SQL changes the version stamp: `eql_v3.version()` and the
 * comment on the `eql_v3` schema. It also changes the ORE block comparator.
 *
 * The comparator now runs a constant number of operations, whatever two
 * values share. Ordering results are unchanged for well-formed values. A
 * block-ORE text value with a malformed term now raises on every
 * comparison. EQL's upgrade note U-001 describes that change.
 *
 * The bundle has the other SQL changes of EQL 3.1.0 too. A comparison of a
 * column with a query operand from another domain now raises. The
 * comparison functions name the schema of their operator. Encrypted JSON
 * arrays have fixes. The EQL changelog lists each change.
 *
 * This edge was first emitted when only the stamp changed. It was re-emitted
 * before publication to bake the comparator.
 *
 * This edge was re-emitted once more before publication. It now records
 * the customer's indexes on `eql_v3.*` functions before the install, and
 * rebuilds them after it. Without that, the install drops those indexes,
 * and Prisma 8 rolls the migration back because the database no longer
 * matches the contract. The older upgrade edges are published, so they do
 * not have these steps.
 *
 * This edge was re-emitted a fourth time before publication, with the
 * baseline. More EQL changes had merged, so the bundle on the Version
 * Packages branch was different from the baked one. The steps of this edge
 * did not change.
 *
 * A database that already recorded the earlier upgrade invariants must
 * still traverse this edge, or it stays on an older EQL surface. Fresh
 * databases never walk it. The baseline bakes 3.1.0 and carries this
 * invariant itself. That keeps `db init` working, because `db init` allows
 * additive operations only.
 *
 * A database that 1.2.x built is on eql-3.0.6, so it walks only this edge.
 * A database that 1.0.0 or 1.1.x built is on eql-3.0.4. It walks the 3.0.5,
 * 3.0.6, and 3.1.0 edges, so one `migrate` installs the bundle three times.
 *
 * That longer walk has two limits. This edge alone holds about 10,800
 * locks until the transaction commits, and the three-edge walk holds about
 * 30,000. A PostgreSQL server with default settings reserves memory for
 * 6,400 locks. The walk therefore stops with `out of shared memory` until
 * someone raises `max_locks_per_transaction`.
 *
 * The 3.0.5 and 3.0.6 edges also drop the customer's indexes. This edge
 * runs after them, so it finds no index to record. The README covers both
 * limits.
 *
 * PUBLISHED — DO NOT RE-EMIT. These bytes are content-addressed into
 * consumer repos (`test/v3/migration-v3.test.ts` pins the hash). A future
 * EQL version ships as a NEW upgrade directory modelled on this one.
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
import {
  CAPTURE_EQL_DEPENDENT_INDEXES_SQL,
  REBUILD_CAPTURED_EQL_INDEXES_SQL,
} from '../../src/migration/eql-index-rebuild-v3'

const EDGE_RELEASE = '3.1.0'

const UPGRADE_LABEL = `Upgrade EQL v3 bundle to eql-${releaseManifest.eqlVersion}`

export default class M extends Migration {
  override describe() {
    // Invariant-only self-edge on the empty-storage hash the baseline
    // lands on.
    return {
      from: '64d4b64f45a5eed5da75f456d92729b2412d5c23b7d6f01bafaa8bdb542016de',
      to: '64d4b64f45a5eed5da75f456d92729b2412d5c23b7d6f01bafaa8bdb542016de',
    }
  }

  override get operations() {
    // In the getter, not at module scope: only an emit reads `operations`.
    // Without it, an emit against any other installed release bakes that
    // release's SQL under this edge's 3.1.0 id.
    if (releaseManifest.eqlVersion !== EDGE_RELEASE) {
      throw new Error(
        `This edge bakes eql-${EDGE_RELEASE}, but the installed @cipherstash/eql is ` +
          `${releaseManifest.eqlVersion}. Published edges are never re-emitted; see DEVELOPING.md.`,
      )
    }
    return [
      rawSql({
        id: 'cipherstash.upgrade-eql-v3-bundle-3.1.0',
        label: UPGRADE_LABEL,
        // The integrity checker rejects a self-edge with no data-class op,
        // so only `migrate` (all classes allowed) can walk this edge.
        operationClass: 'data',
        invariantId: CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
        target: { id: 'postgres' },
        precheck: [],
        // The bundle drops the `eql_v3` schema and creates it again. The
        // bundle keeps the `public.eql_v3_*` storage domains, so encrypted
        // data is safe. PostgreSQL drops every customer index on an
        // `eql_v3.*` function with the schema.
        //
        // The first step records those indexes. The last step builds them
        // again. The first step also stops the migration when another kind
        // of object depends on the schema, such as a view or a policy. See
        // `../../src/migration/eql-index-rebuild-v3.ts`.
        execute: [
          {
            description: 'record the indexes that depend on the eql_v3 schema',
            sql: CAPTURE_EQL_DEPENDENT_INDEXES_SQL,
          },
          { description: UPGRADE_LABEL, sql: readVerifiedInstallSql() },
          {
            description: 'rebuild the recorded indexes',
            sql: REBUILD_CAPTURED_EQL_INDEXES_SQL,
          },
        ],
        postcheck: [
          {
            description: `verify eql_v3.version() reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT eql_v3.version() = '${releaseManifest.eqlVersion}'`,
          },
          {
            description: `verify the eql_v3 schema comment reports ${releaseManifest.eqlVersion}`,
            sql: `SELECT obj_description('eql_v3'::regnamespace, 'pg_namespace') = '${releaseManifest.eqlVersion}'`,
          },
          {
            description: 'verify the typed JSON query domain exists',
            sql: "SELECT to_regtype('eql_v3.query_json') IS NOT NULL",
          },
        ],
      }),
    ]
  }
}

MigrationCLI.run(import.meta.url, M)
