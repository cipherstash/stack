/**
 * v3 baseline migration assertions — the on-disk emitted artefacts for
 * `20260601T0100_install_eql_v3_bundle` and the 3.0.2 / 3.0.4 / 3.0.5 /
 * 3.0.6 / 3.1.0 upgrade edges.
 *
 * The install SQL IS baked into `ops.json`: each migration's self-emit
 * script embeds `readVerifiedInstallSql()` — the installed
 * `@cipherstash/eql`'s bundle, digest-verified against the release
 * manifest — so the migration hash covers the exact bytes every
 * consumer's apply executes. The descriptor (`control.ts`) wires the
 * committed artefacts VERBATIM: no runtime transformation, so the
 * migration identity is byte-identical in this repo, in the descriptor,
 * and in every consumer's vendored `migrations/cipherstash/` copy.
 *
 * Provenance is pinned two ways, kept deliberately separate so the guard
 * survives an EQL version bump. Each published migration has a FROZEN
 * baked-SQL digest tied to its OWN release (never the currently-installed
 * one), so editing published history fails. A single bump-safe LOCKSTEP
 * check then asserts the currently-installed `@cipherstash/eql` release is
 * the SQL baked into *some* published migration — so bumping the dependency
 * without shipping a migration that bakes exactly that release fails, while
 * historical migrations keep their frozen digests untouched.
 */
import { createHash } from 'node:crypto'
import { readdirSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readInstallSql, releaseManifest } from '@cipherstash/eql/sql'
import { computeMigrationHash } from '@prisma/orm-toolchain/migration-tools/hash'
import { materialiseExtensionMigrationPackageIfMissing } from '@prisma/orm-toolchain/migration-tools/io'
import { describe, expect, it } from 'vitest'
import v3Metadata from '../../migrations/20260601T0100_install_eql_v3_bundle/migration.json' with {
  type: 'json',
}
import v3Ops from '../../migrations/20260601T0100_install_eql_v3_bundle/ops.json' with {
  type: 'json',
}
import v3UpgradeMetadata from '../../migrations/20260720T0000_upgrade_eql_v3_3_0_2/migration.json' with {
  type: 'json',
}
import v3UpgradeOps from '../../migrations/20260720T0000_upgrade_eql_v3_3_0_2/ops.json' with {
  type: 'json',
}
import v3Upgrade304Metadata from '../../migrations/20260728T0000_upgrade_eql_v3_3_0_4/migration.json' with {
  type: 'json',
}
import v3Upgrade304Ops from '../../migrations/20260728T0000_upgrade_eql_v3_3_0_4/ops.json' with {
  type: 'json',
}
import v3Upgrade305Metadata from '../../migrations/20260814T0000_upgrade_eql_v3_3_0_5/migration.json' with {
  type: 'json',
}
import v3Upgrade305Ops from '../../migrations/20260814T0000_upgrade_eql_v3_3_0_5/ops.json' with {
  type: 'json',
}
import v3Upgrade306Metadata from '../../migrations/20261002T0000_upgrade_eql_v3_3_0_6/migration.json' with {
  type: 'json',
}
import v3Upgrade306Ops from '../../migrations/20261002T0000_upgrade_eql_v3_3_0_6/ops.json' with {
  type: 'json',
}
import v3Upgrade310Metadata from '../../migrations/20261005T0000_upgrade_eql_v3_3_1_0/migration.json' with {
  type: 'json',
}
import v3Upgrade310Ops from '../../migrations/20261005T0000_upgrade_eql_v3_3_1_0/ops.json' with {
  type: 'json',
}
import headRef from '../../migrations/refs/head.json' with { type: 'json' }
import cipherstashDescriptor from '../../src/exports/control'
import {
  CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
  CIPHERSTASH_V3_INVARIANTS,
} from '../../src/extension-metadata/constants-v3'
import { assertInstallSqlDigest } from '../../src/migration/eql-bundle-v3'
import {
  CAPTURE_EQL_DEPENDENT_INDEXES_SQL,
  REBUILD_CAPTURED_EQL_INDEXES_SQL,
} from '../../src/migration/eql-index-rebuild-v3'
import { onlyEqlBundleSqlOf } from './eql-bundle-step.helpers'

function sha256Hex(input: string): string {
  return createHash('sha256').update(input).digest('hex')
}

/** The EQL bundle that the first operation of `ops` installs. */
function bundleSql(ops: unknown): string {
  const op = (
    ops as ReadonlyArray<{
      readonly execute?: ReadonlyArray<{ readonly sql?: unknown }>
    }>
  )[0]
  return onlyEqlBundleSqlOf(op)
}

/**
 * A descriptor migration with its metadata as `migration.json` stores it.
 *
 * Prisma 8 keeps `formatVersion` out of the in-memory metadata, because the
 * field describes the file, not the migration. `computeMigrationHash` leaves
 * the field out, and the disk writer puts it back. The descriptor's metadata
 * is therefore the committed file without that one field. This function adds
 * the field for the comparison.
 */
function descriptorMigration(dirName: string) {
  const migration = cipherstashDescriptor.contractSpace?.migrations.find(
    (m) => m.dirName === dirName,
  )
  if (!migration) {
    throw new Error(`runtime descriptor is missing migration ${dirName}`)
  }
  expect(migration.metadata).not.toHaveProperty('formatVersion')
  return {
    ...migration,
    package: migration,
    metadata: { formatVersion: 1, ...migration.metadata },
  }
}

// The published migration set, with the three content-addressed facts this
// suite freezes for each: the full artefact identity (`migrationHash`), the
// sha256 of the EQL install SQL baked into its `ops.json`, and `createdAt`.
// All are FROZEN literals tied to each migration's own release — a future EQL
// bump ADDS an entry and never edits an existing one. See the 'every published
// migration is frozen' and 'lockstep' tests below for the rules.
//
// WHY `createdAt` IS PINNED SEPARATELY, given `migrationHash` already covers
// it. `computeMigrationHash` hashes the whole metadata object minus the hash
// field, so a moved `createdAt` does change `migrationHash` — but it surfaces
// as "this digest moved", which on a deliberate re-emit is the expected
// message. The reviewer re-pins the digest and the moved field rides along
// unmentioned.
//
// It must not ride along, because `createdAt` is not provenance. It is the
// PRIMARY TIE-BREAK KEY for neighbour ordering in the migrator's path search
// (`createdAt → to → migrationHash`, see `findPath` /
// `findPathWithInvariants`), so moving it can change which path a database
// walks when more than one is available. The baseline has been re-emitted
// with new bytes several times and kept its original `createdAt` every time,
// which is correct and deliberate: re-emitting the same logical migration must not
// shift its position in the graph. A review has already asked for it to be
// moved forward to "match the new bytes" — that is the change this pin exists
// to make someone argue for rather than make by accident.
const PUBLISHED_MIGRATIONS = [
  {
    dirName: CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    metadata: v3Metadata,
    ops: v3Ops,
    // Re-pinned deliberately at each re-emit (see the migration file's
    // header for the full record):
    //   1. the pre-GA re-emit on the 1.0 release branch, which reclassified
    //      the install op `data` → `additive`, added the upgrade
    //      invariant-carrier ops (so fresh-database `db init` passes its
    //      additive-only policy), and baked eql-3.0.4;
    //   2. eql-3.0.5 (`bad30c9b…`, baking `accde003…`) — never published:
    //      1.1.0 and 1.1.1 ship `1030654387…`, the eql-3.0.4 bundle;
    //   3. eql-3.0.6 (`2fdc7caf…`, baking `9b6dab78…`) — npm consumers saw
    //      `1030654387…` → `2fdc7caf…` in 1.2.0, and 1.2.1 ships it too;
    //   4. this one, for eql-3.1.0 — the second change to a published
    //      baseline, `2fdc7caf…` → this hash. Taken in preference to a
    //      second `from: null` genesis edge duplicating the bundle SQL
    //      forever, while adoption is still small.
    //      Re-pinned once more before 3.1.0 published (`f92f5be5…` /
    //      `af316179…` → these), when 3.1.0's SQL took the
    //      constant-operation ORE block comparator; the 3.1.0 edge below
    //      moved with it (`73432f18…`).
    // The baseline is the ONE migration whose baked digest tracks the
    // pinned release rather than a historical one, which is why the
    // lockstep test below has something to match.

    // Both 3.1.0 directories were emitted a second time before 3.1.0 was
    // published. More EQL changes had merged after the bake. So the bundle
    // on the Version Packages branch was different from the baked one. The
    // hash below moved from `74443423…`. The digest moved from `c9404de3…`.
    createdAt: '2026-07-14T20:10:24.325Z',
    migrationHash:
      '69d43c211eab8f8fe30b433742a35ad21709496f023b0c09e09837c9c228a2c6',
    installSqlSha256:
      'fd5f49b83b2da6ea964bca14ca28bb1b7f3e1b3e2c5fb510c79b12d3a65a22d9',
  },
  {
    dirName: CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    metadata: v3Upgrade310Metadata,
    ops: v3Upgrade310Ops,

    // This edge was re-emitted a third time before 3.1.0 published. It
    // gained the two steps that record and rebuild the customer's indexes.
    // Its hash moved from `f7dba722…` to `5e2c8b17…`. The baseline did not
    // change.
    //
    // It was re-emitted a fourth time with the baseline, from the bundle on
    // the Version Packages branch. Its hash moved from `5e2c8b17…` to this
    // one, and its steps did not change.
    createdAt: '2026-10-05T06:28:35.158Z',
    migrationHash:
      'ea0630613f8a2f82f85dbeaa99a34f71ab255d4bfe9ab6562d353ee9b229033b',
    installSqlSha256:
      'fd5f49b83b2da6ea964bca14ca28bb1b7f3e1b3e2c5fb510c79b12d3a65a22d9',
  },
  {
    dirName: CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
    metadata: v3Upgrade306Metadata,
    ops: v3Upgrade306Ops,
    createdAt: '2026-10-02T04:18:42.588Z',
    migrationHash:
      '70a6714ffb7beedf949b1da2cbf73e6cf40721b63c8f6defe0ed7a203d688f0e',
    installSqlSha256:
      '9b6dab789248f911707f7c1c468c5d455987b47aac4a30fc421bc813073fffb1',
  },
  {
    dirName: CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
    metadata: v3Upgrade305Metadata,
    ops: v3Upgrade305Ops,
    createdAt: '2026-08-14T00:45:14.365Z',
    migrationHash:
      'fbb47670a2e58f88f6c08df6223e5c6f20df6a921eadb5ff66667c864f7cf852',
    installSqlSha256:
      'accde0030b8f356af616175640635f67661d51aa900624b7fb0fb059e8115048',
  },
  {
    dirName: CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
    metadata: v3Upgrade304Metadata,
    ops: v3Upgrade304Ops,
    createdAt: '2026-07-28T10:44:32.390Z',
    migrationHash:
      '0148288d044153f072e364316d96b34d4ecbdb4a2fddf86a9382d9a7b91615ef',
    installSqlSha256:
      '63104a81aac0aebd59fac3765cbe92c3364a7ecbb0bce99e53fbe518d30a0641',
  },
  {
    dirName: CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
    metadata: v3UpgradeMetadata,
    ops: v3UpgradeOps,
    createdAt: '2026-07-20T11:40:17.876Z',
    migrationHash:
      '3853c332e471856e76f14849e30707dc24573fd5c054af7a2afc5343d6665353',
    installSqlSha256:
      '05860ae47b3760cbba9842b22ddf89cf3f03aa49c33b6386f736c271784094b1',
  },
] as const

const MIGRATIONS_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  'migrations',
)

describe('v3 baseline migration (20260601T0100_install_eql_v3_bundle)', () => {
  it('installs under the v3 invariants with six additive rawSql ops', () => {
    // Six ops, all `additive`, so fresh-database `db init` (additive-only
    // policy) can walk this genesis edge: the bundle install itself, plus one
    // no-SQL carrier op per upgrade invariant (3.0.2, 3.0.4, 3.0.5, 3.0.6
    // and 3.1.0). The baked bundle IS the pinned release, so a fresh install
    // lands at 3.1.0 — which satisfies all five invariants, and the
    // shortest-path planner never needs the data-classed upgrade self-edges.
    // `additive` is safe on this edge because the checker's
    // no-op self-edge rule only fires when from === to, and this edge runs
    // from: null → the empty-storage hash — see the rationale comment in
    // the migration file.
    //
    // This op set is what makes a fresh `db init` possible at all: every
    // invariant the head ref requires has to be reachable from THIS edge,
    // because no self-edge can be additive (the integrity checker rejects a
    // self-edge with no data-class op). A new EQL invariant therefore
    // cannot be added to the head ref without a carrier op landing here.
    expect(v3Ops).toHaveLength(6)
    const [
      installOp,
      carrier302,
      carrier304,
      carrier305,
      carrier306,
      carrier310,
    ] = v3Ops as Array<Record<string, unknown>>
    expect(installOp!.id).toBe('cipherstash.install-eql-v3-bundle')
    expect(installOp!.invariantId).toBe(CIPHERSTASH_V3_INVARIANTS.installBundle)
    expect(installOp!.invariantId).toBe('cipherstash:install-eql-v3-bundle-v1')
    expect(installOp!.operationClass).toBe('additive')
    expect(carrier302!.id).toBe('cipherstash.install-provides-eql-v3-3-0-2')
    expect(carrier302!.invariantId).toBe(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
    )
    expect(carrier302!.operationClass).toBe('additive')
    expect(carrier304!.id).toBe('cipherstash.install-provides-eql-v3-3-0-4')
    expect(carrier304!.invariantId).toBe(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
    )
    expect(carrier304!.operationClass).toBe('additive')
    expect(carrier305!.id).toBe('cipherstash.install-provides-eql-v3-3-0-5')
    expect(carrier305!.invariantId).toBe(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
    )
    expect(carrier305!.operationClass).toBe('additive')
    expect(carrier306?.id).toBe('cipherstash.install-provides-eql-v3-3-0-6')
    expect(carrier306?.invariantId).toBe(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
    )
    expect(carrier306?.operationClass).toBe('additive')
    expect(carrier310?.id).toBe('cipherstash.install-provides-eql-v3-3-1-0')
    expect(carrier310?.invariantId).toBe(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    )
    expect(carrier310?.operationClass).toBe('additive')
    // The carriers ship no SQL — the preceding install op's bundle is
    // already the pinned release, which satisfies every upgrade invariant.
    expect(carrier302!.execute).toEqual([])
    expect(carrier304!.execute).toEqual([])
    expect(carrier305!.execute).toEqual([])
    expect(carrier306?.execute).toEqual([])
    expect(carrier310?.execute).toEqual([])
  })

  it('every published migration is frozen — artefact identity and baked-SQL provenance are pinned', () => {
    // Each entry pins two content-addressed facts about a PUBLISHED
    // migration: its full artefact identity (`migrationHash`) and the digest
    // of the EQL install SQL baked into its `ops.json`. Both are frozen
    // literals — these artefacts live byte-for-byte in consumers' repos and
    // database ledgers, so a change here is a history rewrite (revert it and
    // ship a NEW migration directory instead). Crucially these are pinned to
    // each migration's OWN release, NOT to the currently-installed
    // @cipherstash/eql, so a future EQL bump leaves them untouched — the
    // lockstep test below is what ties the installed release to a migration.
    for (const m of PUBLISHED_MIGRATIONS) {
      expect(m.metadata.migrationHash, `${m.dirName} migrationHash`).toBe(
        m.migrationHash,
      )
      const sql = bundleSql(m.ops)
      expect(sha256Hex(sql), `${m.dirName} baked SQL digest`).toBe(
        m.installSqlSha256,
      )
      expect(sql).toContain('EQL v3 schema creation')

      // Asserted after the digest, and separately from it, so the failure
      // reads as "a path-selection key moved" rather than as one more digest
      // to re-pin. `createdAt` is the primary tie-break in the migrator's
      // neighbour ordering (`createdAt → to → migrationHash`), NOT a record of
      // when these bytes were written — the baseline has been re-emitted
      // several times and correctly kept its original value every time. See the note on
      // PUBLISHED_MIGRATIONS for why moving it is a decision to argue, not a
      // tidy-up to wave through.
      expect(
        m.metadata.createdAt,
        `${m.dirName} createdAt — this is the migrator's path-ordering key, not provenance. A re-emit keeps it; only a genuinely NEW migration gets a new one.`,
      ).toBe(m.createdAt)
    }
  })

  it('the migration set on disk is fully pinned — no unpinned or stale entries', () => {
    // Completeness: adding a migration directory without a
    // PUBLISHED_MIGRATIONS entry (or leaving a stale entry after a rename)
    // fails here, so the frozen-history guard above can never silently miss a
    // migration.
    const onDisk = readdirSync(MIGRATIONS_DIR, { withFileTypes: true })
      .filter(
        (e) => e.isDirectory() && e.name !== 'refs' && e.name !== 'snapshots',
      )
      .map((e) => e.name)
      .sort()
    expect(onDisk).toEqual(
      [...PUBLISHED_MIGRATIONS.map((m) => m.dirName)].sort(),
    )
  })

  it('the installed @cipherstash/eql release is baked by some published migration (lockstep)', () => {
    // Bump-safe lockstep: the currently-pinned EQL release must be the SQL
    // baked into at least one published migration. Bumping @cipherstash/eql
    // without adding (or already shipping) a migration that bakes exactly
    // that release's SQL fails here — while historical migrations keep their
    // own frozen digests above, so this never self-destructs on a bump.
    expect(PUBLISHED_MIGRATIONS.map((m) => m.installSqlSha256)).toContain(
      releaseManifest.installSqlSha256,
    )
    // @cipherstash/eql resolves in-tree (`workspace:*` → packages/eql), and
    // @cipherstash/stack encodes the v3 domain types against the same
    // release. The `*` is load-bearing in the PACKED tarball, not here: pnpm
    // rewrites it to the exact version, so a consumer installs that release
    // and not a later 3.0.x published from cipherstash/encrypt-query-language while
    // these baked migrations stay frozen. Bump this marker together with the
    // dependency and the new migration.
    //
    // TWO values, for one release cycle only. The 3.1.0 migrations land on
    // main AHEAD of the Version Packages PR that bumps @cipherstash/eql
    // 3.0.6 → 3.1.0, because that PR's own CI runs this suite and needs a
    // migration baking 3.1.0 to already exist. Between the two merges the
    // installed release is 3.0.6 (baked by the 3.0.6 edge); after it, 3.1.0
    // (baked by the baseline and the 3.1.0 edge). Narrow this to '3.1.0'
    // once the bump has merged.
    expect(['3.0.6', '3.1.0']).toContain(releaseManifest.eqlVersion)
  })

  it('the descriptor wires the committed artefacts verbatim — one identity everywhere', () => {
    // No runtime transformation: the descriptor's package must be
    // byte-identical to the committed artefact, which is what the CLI
    // seed phase materialises into a consumer's migrations/cipherstash/
    // and what verifyMigrationHash re-checks on every disk read. (The
    // previous design injected SQL here and recomputed the hash, so the
    // migration's identity varied with the installed @cipherstash/eql —
    // every EQL bump orphaned consumers' vendored copies.)
    const v3Baseline = descriptorMigration(
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    )
    expect(v3Baseline.metadata).toEqual(v3Metadata)
    expect(v3Baseline.ops).toEqual(v3Ops)
  })

  it('materialises the descriptor package and verifies it on read', async () => {
    // Prisma's disk writer must write the package unchanged, exactly as
    // Prisma receives it from the descriptor. The bytes read back must still
    // have the hash the package names.
    const v3Baseline = descriptorMigration(
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    )
    const root = await mkdtemp(join(tmpdir(), 'prisma-next-eql-v3-'))
    try {
      await materialiseExtensionMigrationPackageIfMissing(
        root,
        v3Baseline.package,
      )
      const read = async (file: string) =>
        JSON.parse(await readFile(join(root, v3Baseline.dirName, file), 'utf8'))
      const metadata = await read('migration.json')
      const ops = await read('ops.json')
      expect(metadata).toEqual(v3Metadata)
      expect(ops).toEqual(v3Ops)
      expect(computeMigrationHash(metadata, ops)).toBe(metadata.migrationHash)
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })

  it('assertInstallSqlDigest refuses SQL the release manifest does not attest to', () => {
    // The emit-time tamper/corruption guard: only bytes matching the
    // installed manifest's installSqlSha256 may enter an ops.json.
    const genuine = readInstallSql()
    expect(assertInstallSqlDigest(genuine)).toBe(genuine)
    expect(() => assertInstallSqlDigest(`${genuine}\n-- appended`)).toThrow(
      /digest verification/,
    )
    expect(() => assertInstallSqlDigest('DROP TABLE users;')).toThrow(
      /digest verification/,
    )
  })

  it('emits no add_search_config / remove_search_config ops', () => {
    const json = JSON.stringify(v3Ops)
    expect(json).not.toContain('add_search_config')
    expect(json).not.toContain('remove_search_config')
  })

  it('is an invariant-only genesis edge (from: null → the empty-storage hash)', () => {
    // The package is EQL v3 only, so this is the genesis migration and its
    // root: `from: null`. The v3 bundle adds no contract-space storage,
    // so `to` is the empty-storage hash (the contract models no tables).
    expect(v3Metadata.from).toBeNull()
    expect(v3Metadata.to).toBe(headRef.hash)
    // Provides ALL invariants (sorted): the install itself plus every
    // upgrade invariant, carried because the baked bundle is the pinned
    // release — this is what lets a fresh database satisfy the head ref
    // from this single all-additive edge.
    expect(v3Metadata.providedInvariants).toEqual(
      [
        CIPHERSTASH_V3_INVARIANTS.installBundle,
        CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
        CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
        CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
        CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
        CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
      ].sort(),
    )
  })

  it('the genesis edge alone satisfies the head ref — fresh db init needs no self-edge', () => {
    // The additive-only property, asserted directly rather than left
    // implicit in the two tests above. `db init` runs with
    // `allowedOperationClasses: ['additive']`, and every upgrade edge is a
    // self-edge that MUST carry a data-class op (the integrity checker
    // rejects a self-edge without one as a no-op). So a required invariant
    // that this edge does not provide is unreachable on a fresh database —
    // the PN-RUN-3020 failure mode that the carrier ops exist to prevent.
    const genesisInvariants = new Set<string>(v3Metadata.providedInvariants)
    for (const required of headRef.invariants) {
      expect(genesisInvariants.has(required), `${required} on genesis`).toBe(
        true,
      )
    }
    for (const op of v3Ops as Array<Record<string, unknown>>) {
      expect(op.operationClass, `${op.id} class`).toBe('additive')
    }
  })

  it('adds a distinct 3.0.2 upgrade edge for already-baselined databases', () => {
    expect(CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME).toBe(
      '20260720T0000_upgrade_eql_v3_3_0_2',
    )
    expect(v3UpgradeMetadata.from).toBe(v3Metadata.to)
    expect(v3UpgradeMetadata.to).toBe(v3Metadata.to)
    expect(v3UpgradeMetadata.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
    ])
    // The upgrade bakes a re-install-safe bundle (the install SQL
    // drops/recreates the eql_v3 operator schemas and guards the
    // public.eql_v3_* domain creation); its baked-SQL provenance is pinned
    // in PUBLISHED_MIGRATIONS above.
    expect(v3UpgradeOps).toHaveLength(1)

    const runtimeUpgrade = descriptorMigration(
      CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
    )
    expect(runtimeUpgrade.metadata).toEqual(v3UpgradeMetadata)
    expect(runtimeUpgrade.ops).toEqual(v3UpgradeOps)
  })

  it('adds a distinct 3.0.4 upgrade edge for databases on an older bundle', () => {
    expect(CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME).toBe(
      '20260728T0000_upgrade_eql_v3_3_0_4',
    )
    expect(v3Upgrade304Metadata.from).toBe(v3Metadata.to)
    expect(v3Upgrade304Metadata.to).toBe(v3Metadata.to)
    expect(v3Upgrade304Metadata.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
    ])
    expect(v3Upgrade304Ops).toHaveLength(1)
    const op = (v3Upgrade304Ops as Array<Record<string, unknown>>)[0]!
    // Self-edge (from === to), so the integrity checker requires a
    // data-class op; only `migrate` (all classes allowed) walks it — fresh
    // databases get 3.0.4 from the all-additive install edge instead.
    expect(op.operationClass).toBe('data')

    const runtimeUpgrade = descriptorMigration(
      CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
    )
    expect(runtimeUpgrade.metadata).toEqual(v3Upgrade304Metadata)
    expect(runtimeUpgrade.ops).toEqual(v3Upgrade304Ops)
  })

  it('adds a distinct 3.0.5 upgrade edge for databases on an older bundle', () => {
    expect(CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME).toBe(
      '20260814T0000_upgrade_eql_v3_3_0_5',
    )
    expect(v3Upgrade305Metadata.from).toBe(v3Metadata.to)
    expect(v3Upgrade305Metadata.to).toBe(v3Metadata.to)
    expect(v3Upgrade305Metadata.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
    ])
    expect(v3Upgrade305Ops).toHaveLength(1)
    const op = (v3Upgrade305Ops as Array<Record<string, unknown>>)[0]!
    // Self-edge (from === to), so the integrity checker requires a
    // data-class op; only `migrate` (all classes allowed) walks it — fresh
    // databases get the pinned release from the all-additive install edge.
    expect(op.operationClass).toBe('data')

    const runtimeUpgrade = descriptorMigration(
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
    )
    expect(runtimeUpgrade.metadata).toEqual(v3Upgrade305Metadata)
    expect(runtimeUpgrade.ops).toEqual(v3Upgrade305Ops)
  })

  it('the 3.0.5 upgrade edge carries the rename AND the deprecated aliases', () => {
    // The behavioural content of this release: `eql_v3.ste_vec_contains`
    // became `eql_v3.jsonb_document_contains`, and the old name was KEPT as
    // a deprecated delegating alias. Assert against the baked bytes, so an
    // upgrade edge shipping a bundle without the rename — the skew this
    // whole lockstep scheme exists to catch — fails here.
    //
    // This asserted `not.toContain('ste_vec_contains')` until upstream
    // 142f41d8 restored both overloads as aliases, which is what makes 3.0.5
    // a genuinely non-breaking patch: the operators never moved, the
    // PostgREST-facing `jsonb_contains`/`jsonb_contained_by` never moved, and
    // now direct callers of the old name keep working too. Asserting absence
    // would now fail against the published bundle — so assert the SHAPE
    // instead: exactly two alias definitions, both delegating to the new
    // name, and no remaining call site that still routes through the old one.
    const sql = bundleSql(v3Upgrade305Ops)
    expect(sql).toContain('eql_v3.jsonb_document_contains')

    const aliasDefs = sql.match(/CREATE FUNCTION eql_v3\.ste_vec_contains\(/g)
    expect(aliasDefs).toHaveLength(2)

    // Delegation, not a second copy of the implementation: every alias body
    // is a one-line SELECT through the new name. A duplicated body would
    // drift from the real implementation with nothing to catch it.
    for (const body of sql.matchAll(
      /CREATE FUNCTION eql_v3\.ste_vec_contains\([^)]*\)[\s\S]*?\$\$([\s\S]*?)\$\$/g,
    )) {
      expect(body[1]).toContain('eql_v3.jsonb_document_contains')
    }

    // Both are marked deprecated in the database itself, not only in the
    // generated docs — `COMMENT ON FUNCTION` is what a DBA inspecting the
    // schema actually sees.
    expect(
      sql.match(/COMMENT ON FUNCTION eql_v3\.ste_vec_contains\(/g),
    ).toHaveLength(2)
  })

  it('adds a distinct 3.0.6 upgrade edge for databases on an older bundle', () => {
    expect(CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME).toBe(
      '20261002T0000_upgrade_eql_v3_3_0_6',
    )
    expect(CIPHERSTASH_V3_INVARIANTS.upgradeBundle306).toBe(
      'cipherstash:upgrade-eql-v3-bundle-3.0.6-v1',
    )
    expect(v3Upgrade306Metadata.from).toBe(v3Metadata.to)
    expect(v3Upgrade306Metadata.to).toBe(v3Metadata.to)
    expect(v3Upgrade306Metadata.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
    ])
    expect(v3Upgrade306Ops).toHaveLength(1)
    const [op] = v3Upgrade306Ops as Array<Record<string, unknown>>
    expect(op?.id).toBe('cipherstash.upgrade-eql-v3-bundle-3.0.6')
    expect(op?.invariantId).toBe(CIPHERSTASH_V3_INVARIANTS.upgradeBundle306)
    // Self-edge (from === to), so the integrity checker requires a
    // data-class op; only `migrate` (all classes allowed) walks it — fresh
    // databases get the pinned release from the all-additive install edge.
    expect(op?.operationClass).toBe('data')

    const runtimeUpgrade = descriptorMigration(
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
    )
    expect(runtimeUpgrade.metadata).toEqual(v3Upgrade306Metadata)
    expect(runtimeUpgrade.ops).toEqual(v3Upgrade306Ops)
  })

  it('the 3.0.6 upgrade edge bakes eql-3.0.6', () => {
    // 3.0.6 changes nothing but the version stamp: `eql_v3.version()` and
    // the schema comment. So the stamp IS the behavioural content, and it is
    // what the edge's postcheck reads back — assert it in the baked bytes,
    // and that no 3.0.5 stamp is left behind.
    const sql = bundleSql(v3Upgrade306Ops)
    expect(sql).toContain("SELECT '3.0.6';")
    expect(sql).toContain("COMMENT ON SCHEMA eql_v3 IS '3.0.6';")
    expect(sql).not.toContain("SELECT '3.0.5';")
    const versionChecks = (
      v3Upgrade306Ops as ReadonlyArray<{
        postcheck: ReadonlyArray<{ sql: string }>
      }>
    )
      .flatMap((op) => op.postcheck)
      .map((check) => check.sql)
      .filter((sql) => sql.includes('eql_v3.version()'))
    expect(versionChecks).toEqual(["SELECT eql_v3.version() = '3.0.6'"])
  })

  it('adds a distinct 3.1.0 upgrade edge for databases on an older bundle', () => {
    expect(CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME).toBe(
      '20261005T0000_upgrade_eql_v3_3_1_0',
    )
    expect(CIPHERSTASH_V3_INVARIANTS.upgradeBundle310).toBe(
      'cipherstash:upgrade-eql-v3-bundle-3.1.0-v1',
    )
    expect(v3Upgrade310Metadata.from).toBe(v3Metadata.to)
    expect(v3Upgrade310Metadata.to).toBe(v3Metadata.to)
    expect(v3Upgrade310Metadata.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    ])
    expect(v3Upgrade310Ops).toHaveLength(1)
    const [op] = v3Upgrade310Ops as Array<Record<string, unknown>>
    expect(op?.id).toBe('cipherstash.upgrade-eql-v3-bundle-3.1.0')
    expect(op?.invariantId).toBe(CIPHERSTASH_V3_INVARIANTS.upgradeBundle310)
    // Self-edge (from === to), so the integrity checker requires a
    // data-class op; only `migrate` (all classes allowed) walks it — fresh
    // databases get 3.1.0 from the all-additive install edge instead.
    expect(op?.operationClass).toBe('data')

    const runtimeUpgrade = descriptorMigration(
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    )
    expect(runtimeUpgrade.metadata).toEqual(v3Upgrade310Metadata)
    expect(runtimeUpgrade.ops).toEqual(v3Upgrade310Ops)
  })

  it('the 3.1.0 upgrade edge records the indexes before the bundle and rebuilds them after it', () => {
    // The bundle drops the `eql_v3` schema with CASCADE, and PostgreSQL drops
    // every customer index on an `eql_v3.*` function with it. Prisma 8 then
    // rolls the migration back, because the database no longer matches the
    // contract. The order of the three steps is the fix, so it is pinned.
    const [op] = v3Upgrade310Ops as Array<{
      execute: ReadonlyArray<{ description: string; sql: string }>
    }>
    expect(op?.execute.map((step) => step.description)).toEqual([
      'record the indexes that depend on the eql_v3 schema',
      'Upgrade EQL v3 bundle to eql-3.1.0',
      'rebuild the recorded indexes',
    ])
    expect(op?.execute[0]?.sql).toBe(CAPTURE_EQL_DEPENDENT_INDEXES_SQL)
    expect(op?.execute[1]?.sql).toBe(bundleSql(v3Upgrade310Ops))
    expect(op?.execute[2]?.sql).toBe(REBUILD_CAPTURED_EQL_INDEXES_SQL)
  })

  it('the older upgrade edges are published, so they keep their single bundle step', () => {
    for (const ops of [
      v3UpgradeOps,
      v3Upgrade304Ops,
      v3Upgrade305Ops,
      v3Upgrade306Ops,
    ]) {
      const [op] = ops as Array<{ execute: ReadonlyArray<unknown> }>
      expect(op?.execute).toHaveLength(1)
    }
  })

  it('the 3.1.0 upgrade edge and the genesis edge both bake eql-3.1.0', () => {
    // Each edge's postcheck reads the version stamp back. So assert the
    // stamp in the baked bytes of both edges that install this release.
    // Also assert that no 3.0.6 stamp is left behind.
    for (const [name, ops] of [
      [CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME, v3Upgrade310Ops],
      [CIPHERSTASH_V3_BASELINE_MIGRATION_NAME, v3Ops],
    ] as const) {
      const sql = bundleSql(ops)
      expect(sql, `${name} version()`).toContain("SELECT '3.1.0';")
      expect(sql, `${name} schema comment`).toContain(
        "COMMENT ON SCHEMA eql_v3 IS '3.1.0';",
      )
      expect(sql, `${name} stale stamp`).not.toContain("SELECT '3.0.6';")
    }

    // Every version postcheck on both edges reads back 3.1.0 — an edge that
    // baked 3.1.0 but checked for 3.0.6 would fail on every apply.
    const versionChecks = [
      ...(v3Ops as unknown[]),
      ...(v3Upgrade310Ops as unknown[]),
    ]
      .flatMap(
        (op) => (op as { postcheck: ReadonlyArray<{ sql: string }> }).postcheck,
      )
      .map((check) => check.sql)
      .filter((sql) => sql.includes('eql_v3.version()'))
    expect(versionChecks.length).toBeGreaterThan(0)
    for (const sql of versionChecks) {
      expect(sql).toBe("SELECT eql_v3.version() = '3.1.0'")
    }
  })

  it('pins the head ref at the unchanged hash with all invariants', () => {
    expect(headRef.hash).toBe(v3Metadata.to)
    expect(headRef.invariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.installBundle,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    ])
  })
})
