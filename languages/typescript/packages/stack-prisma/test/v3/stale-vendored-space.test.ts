/**
 * These tests show what happens when a project keeps an old
 * `migrations/cipherstash/` directory and upgrades this package.
 *
 * The directory is old when `@cipherstash/stack-prisma` 1.0.0, 1.1.x, or
 * 1.2.x generated it. Keeping it through an upgrade is supported. The README
 * section "Keeping `migrations/cipherstash/` current" says to run
 * `prisma contract emit` after an upgrade. That command copies in the
 * migrations the new package adds, and `prisma migration plan` makes the
 * same copy. The README says to regenerate the directory once every
 * database has migrated.
 *
 * ## Which install migration each release shipped
 *
 * The install migration is `20260601T0100_install_eql_v3_bundle`. The
 * package has re-emitted it twice since first publishing it:
 *
 *   - 1.0.0, 1.1.0, and 1.1.1 ship it with eql-3.0.4.
 *   - 1.2.0 and 1.2.1 ship it with eql-3.0.6.
 *   - This package ships it with eql-3.1.0. `SHIPPED_BASELINE_HASH` below
 *     is its hash.
 *
 * A re-emit with eql-3.0.5 existed on main only. It was never published.
 *
 * ## What the fixtures are
 *
 * The fixtures are the published directories as Prisma's upgrade scripts
 * rewrite them. The releases above ran on Prisma Next 0.17, and Prisma 8
 * reads none of their files as published. To move to Prisma 8, a project
 * runs Prisma's own scripts. The scripts rewrite `migrations/cipherstash/`
 * in place, including its hashes.
 *
 * The two fixture hashes come from a real run. We took the example app as
 * tagged at 1.1.0 and at 1.2.1. We ran Prisma's app upgrade scripts for
 * 8.0.0-rc.15, rc.26, and rc.29 over each. That run changed the hashes:
 *
 *   - The published hash `1030654387…` became `STALE_PRE_305_BASELINE_HASH`.
 *   - The published hash `2fdc7caf…` became `STALE_1_2_BASELINE_HASH`.
 *   - Each upgrade migration got the hash this package ships for it.
 *
 * ## Why Prisma does not report an old directory
 *
 * The rewritten directory is old, but every file in it is intact. Migration
 * directories are content-addressed, and normally nobody changes one after
 * writing it. Prisma has no check for an old directory that is intact. We
 * learned this by reading Prisma's code. No live database was involved.
 *
 *   - Prisma computes `migrationHash` over the directory's own bytes. An
 *     old install migration that is intact passes every integrity check. No
 *     code compares a directory on disk with the one the package ships.
 *   - `prisma contract emit` and `prisma migration plan` both run the seed
 *     phase. The seed phase writes the package's migrations with
 *     `materialiseExtensionMigrationPackageIfMissing`. That function skips
 *     a directory that exists. The old install migration stays, without a
 *     message. The seed phase writes only the new upgrade directories. It
 *     does overwrite `refs/head.json`.
 *   - `prisma db init`, `db update`, and `db migrate` then plan from the
 *     files on disk only. They do not read the package's migrations again.
 *
 * ## Which code is Prisma's, and which is this suite's model
 *
 * Prisma exports the functions that write a migration, hash a migration,
 * and skip an existing directory in the seed phase. The tests call those
 * functions.
 *
 * Prisma does not export the hash check it makes on load. Prisma does not
 * export the walk over the migrations on disk either. Up to 8.0.0-rc.28,
 * Prisma exported both, as `readMigrationsDir` and
 * `computeExtensionSpaceApplyPath`. From 8.0.0-rc.29, both are private to
 * the Prisma CLI. `readSpace` and `applyPath` below replace them:
 *
 *   - `readSpace` recomputes the hash of each directory with Prisma's
 *     `computeMigrationHash`. `readSpace` then compares that hash with the
 *     stored one. Prisma makes no other check on load.
 *   - `applyPath` models the planner for the one graph shape this extension
 *     ships. That shape is one starting migration, followed by migrations
 *     that keep the contract hash the same. Each of those later migrations
 *     provides an invariant: a name a migration records in the database
 *     when it has run.
 *
 *     On an empty database, `applyPath` takes the starting migration.
 *     `applyPath` then takes each later migration that provides an
 *     invariant the database lacks, oldest first. `applyPath` throws on any
 *     other shape, so that it never guesses.
 *
 * ## How the model was checked
 *
 * Every expectation below was first pinned against Prisma's two functions,
 * on rc.28. The model has to reproduce all of them.
 *
 * A model can still differ from the CLI. So we also ran the most important
 * cases on a real database with the real CLI:
 *
 *   - A database built by 1.2.1 applies only the 3.1.0 migration.
 *   - A new database on a regenerated directory applies only the starting
 *     migration.
 *   - On a new database with the 1.2.1 directory, `prisma db init` refuses.
 *     The error is `[MIGRATION.POLICY_VIOLATION] Operation
 *     cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is not
 *     allowed by policy.`
 *
 * We did not run the cases from before 3.0.5 on a real database.
 *
 * ## How the suite runs
 *
 * The suite needs no network, and every run gives the same result. Each
 * fixture is rebuilt from files already in this repository. The fixture's
 * content hash proves that its bytes match the published ones. The suite
 * therefore runs in the normal
 * `pnpm --filter @cipherstash/stack-prisma test`, with no environment check
 * and no skipped test.
 */
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { MigrationPlanOperation } from '@prisma/orm-framework/components/control'
import { computeMigrationHash } from '@prisma/orm-toolchain/migration-tools/hash'
import {
  materialiseExtensionMigrationPackageIfMissing,
  writeMigrationPackage,
} from '@prisma/orm-toolchain/migration-tools/io'
import type { MigrationOps } from '@prisma/orm-toolchain/migration-tools/package'
import {
  emitContractSpaceArtifacts,
  spaceMigrationDirectory,
} from '@prisma/orm-toolchain/migration-tools/spaces'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import v3BaselineMetadata from '../../migrations/20260601T0100_install_eql_v3_bundle/migration.json' with {
  type: 'json',
}
import headRef from '../../migrations/refs/head.json' with { type: 'json' }
import cipherstashDescriptor from '../../src/exports/control'
import { CIPHERSTASH_SPACE_ID } from '../../src/extension-metadata/constants'
import {
  CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
  CIPHERSTASH_V3_INVARIANTS,
} from '../../src/extension-metadata/constants-v3'

/**
 * The `migrationHash` of a vendored pre-3.0.5
 * `20260601T0100_install_eql_v3_bundle` once Prisma's upgrade scripts have
 * rewritten it for Prisma 8. Recorded here as the fixture's acceptance
 * criterion, not as live history: the frozen set of CURRENT hashes lives in
 * `migration-v3.test.ts`.
 *
 * Read off a real run of those scripts over the example app as tagged at
 * `@cipherstash/stack-prisma@1.1.0`, whose vendored baseline carried the
 * published hash `1030654387…`. 1.0.0 shipped the SAME BYTES under an older
 * hash format (see `STALE_1_0_0_BASELINE_HASH_PRE_017`).
 */
const STALE_PRE_305_BASELINE_HASH =
  '1d32f54869943c364418e8d144cfc6b31c070f8e912c5e76422e18190ef6400c'

/**
 * The `migrationHash` of the eql-3.0.6 baseline that
 * `@cipherstash/stack-prisma@1.2.0` and `@1.2.1` ship, once Prisma's upgrade
 * scripts have rewritten it for Prisma 8. Read off a real run of those
 * scripts over the example app as tagged at 1.2.1, whose vendored baseline
 * carried the published hash `2fdc7caf…`.
 */
const STALE_1_2_BASELINE_HASH =
  '3b9c801d6964080c09fc67a39cc76c00236fb1e3e6135c4bcf138fff56435a60'

/**
 * The baseline `migrationHash` this package ships today — the eql-3.1.0
 * re-emit. Mirrors the frozen pin in `migration-v3.test.ts`; asserted here
 * only to show the fixtures are NOT the current artefact.
 */
const SHIPPED_BASELINE_HASH =
  '744434233eeca3b6bfc7debd77a97d50d0ee37fb9e6c0bd9b882c8700805f980'

/**
 * What `@cipherstash/stack-prisma@1.0.0` stored for the same directory. The
 * value is in the hash format from before Prisma Next 0.17. That format has
 * a `sha256:` prefix.
 *
 * This value cannot replace the constant above, and the 1.0.0 case below
 * depends on that. Prisma recomputes a hash with no prefix over these bytes.
 * That hash never equals a stored value that has a prefix. Prisma's hash
 * check on load therefore reports a directory from 1.0.0. The check does
 * not report a directory from 1.1.0.
 */
const STALE_1_0_0_BASELINE_HASH_PRE_017 =
  'sha256:fc495f7f59e6d18ae8e3df594a38898263ca91f8f5fb5f625bff20d04a0d7223'

/** The three invariants a pre-3.0.5 install recorded on the marker row. */
const INVARIANTS_PRE_305 = [
  CIPHERSTASH_V3_INVARIANTS.installBundle,
  CIPHERSTASH_V3_INVARIANTS.upgradeBundle302,
  CIPHERSTASH_V3_INVARIANTS.upgradeBundle304,
] as const

/** The five invariants a 1.2.x install recorded on the marker row. */
const INVARIANTS_1_2 = [
  ...INVARIANTS_PRE_305,
  CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
  CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
] as const

/**
 * The runner's apply-time policy gate, reproduced. `db init` runs with
 * `allowedOperationClasses: ['additive']`; the Postgres target's
 * `enforcePolicyCompatibility` refuses the whole run on the first op
 * outside that set, naming only the operation id and its class.
 * (`migrate` and `db update` allow more classes — `migrate` allows all
 * four, which is why the same on-disk state behaves differently there.)
 */
function opsRefusedByDbInitPolicy(
  ops: ReadonlyArray<{ readonly id: string; readonly operationClass: string }>,
): readonly string[] {
  return ops.filter((op) => op.operationClass !== 'additive').map((op) => op.id)
}

/**
 * The SQL target's op shape. `MigrationPlanOperation` (the framework's
 * base type) carries only `id` / `label` / `operationClass` /
 * `invariantId`; the `execute` / `postcheck` step lists are added by
 * `@prisma/orm-target-postgres` and are what this suite reads. Declared
 * locally so the single widening cast lives in `asSqlOps` below rather
 * than at every use site.
 */
interface SqlMigrationOp extends MigrationPlanOperation {
  readonly execute: ReadonlyArray<{
    readonly description: string
    readonly sql: string
  }>
  readonly postcheck: ReadonlyArray<{
    readonly description: string
    readonly sql: string
  }>
}

function asSqlOps(ops: MigrationOps): readonly SqlMigrationOp[] {
  return ops as readonly SqlMigrationOp[]
}

function descriptorSpace() {
  const space = cipherstashDescriptor.contractSpace
  if (!space) throw new Error('descriptor ships no contractSpace')
  return space
}

function descriptorPackage(dirName: string) {
  const pkg = descriptorSpace().migrations.find((m) => m.dirName === dirName)
  if (!pkg) throw new Error(`descriptor is missing ${dirName}`)
  return pkg
}

/** A migration's `migration.json`, as the descriptor's own packages type it. */
type PackageMetadata = ReturnType<typeof descriptorPackage>['metadata']

interface OnDiskPackage {
  readonly dirName: string
  readonly metadata: PackageMetadata
  readonly ops: MigrationOps
}

/**
 * Load a space's migrations and check each against its stored hash.
 *
 * Stands in for Prisma's `readMigrationsDir`, private since 8.0.0-rc.29. The
 * check is the same one: Prisma's `computeMigrationHash` over the directory's
 * own metadata and ops, compared with the `migrationHash` it stores. A
 * directory that fails is still returned, as Prisma returns it.
 */
async function readSpace(spaceDir: string): Promise<{
  readonly packages: readonly OnDiskPackage[]
  readonly problems: ReadonlyArray<{
    readonly kind: 'hashMismatch'
    readonly dirName: string
    readonly stored: string
    readonly computed: string
  }>
}> {
  const packages: OnDiskPackage[] = []
  const problems: Array<{
    kind: 'hashMismatch'
    dirName: string
    stored: string
    computed: string
  }> = []
  const entries = await readdir(spaceDir, { withFileTypes: true })
  for (const entry of entries
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort()) {
    const dir = join(spaceDir, entry)
    let manifest: string
    try {
      manifest = await readFile(join(dir, 'migration.json'), 'utf8')
    } catch {
      // `refs/` and anything else that is not a migration.
      continue
    }
    const metadata = JSON.parse(manifest) as PackageMetadata
    const ops = JSON.parse(
      await readFile(join(dir, 'ops.json'), 'utf8'),
    ) as MigrationOps
    const { migrationHash: stored, ...envelope } = metadata
    const computed = computeMigrationHash(envelope, ops)
    if (computed !== stored) {
      problems.push({ kind: 'hashMismatch', dirName: entry, stored, computed })
    }
    packages.push({ dirName: entry, metadata, ops })
  }
  return { packages, problems }
}

/**
 * Rebuild an older published baseline package from artefacts still in this
 * repo.
 *
 * Every byte is recoverable without a fixture blob: an older baseline's
 * install SQL is the same bundle the upgrade edge for its release bakes
 * (`migration-v3.test.ts` pins both digests), and the surrounding op shape
 * differs from today's baseline only in the release string and the carrier
 * ops added since. Each reconstruction is *proved* faithful by hashing it:
 * the fixture tests demand the `migrationHash` npm published. Content
 * addressing makes that an exact-bytes assertion, so a fixture cannot
 * silently drift into "some old-looking baseline".
 */
function rewindShippedBaseline(args: {
  readonly release: string
  readonly bundleDirName: string
  readonly invariants: readonly string[]
  readonly migrationHash: string
}): {
  readonly metadata: PackageMetadata
  readonly ops: readonly SqlMigrationOp[]
} {
  const shipped = asSqlOps(
    descriptorPackage(CIPHERSTASH_V3_BASELINE_MIGRATION_NAME).ops,
  )
  const [install, ...carriers] = shipped
  // Read off the artefact, not written here: a literal goes stale at the
  // next EQL bump, `replaceAll` then matches nothing, and the fixtures fail
  // on a `migrationHash` mismatch that does not name the cause.
  const shippedRelease = install?.label.match(/eql-(\d+\.\d+\.\d+)/)?.[1]
  if (shippedRelease === undefined) {
    throw new Error(
      'shipped baseline install op no longer names its eql release in its label',
    )
  }
  const rewind = (text: string): string =>
    text.replaceAll(shippedRelease, args.release)
  const bundleSql = asSqlOps(descriptorPackage(args.bundleDirName).ops)[0]
    ?.execute[0]?.sql
  if (!install || bundleSql === undefined) {
    throw new Error('shipped artefacts no longer have the expected op shape')
  }
  const keptCarriers = carriers.filter(
    (op) =>
      op.invariantId !== undefined && args.invariants.includes(op.invariantId),
  )
  if (keptCarriers.length !== args.invariants.length - 1) {
    throw new Error('shipped baseline is missing a carrier op')
  }

  const ops: readonly SqlMigrationOp[] = [
    {
      ...install,
      label: rewind(install.label),
      execute: [
        {
          description: rewind(install.execute[0]?.description ?? ''),
          sql: bundleSql,
        },
      ],
    },
    // The carriers are byte-identical apart from the release string their
    // version postchecks interpolate (the 3.0.2 carrier has none).
    ...keptCarriers.map((carrier) => ({
      ...carrier,
      postcheck: carrier.postcheck.map((check) => ({
        description: rewind(check.description),
        sql: rewind(check.sql),
      })),
    })),
  ]

  const metadata: PackageMetadata = {
    ...descriptorPackage(CIPHERSTASH_V3_BASELINE_MIGRATION_NAME).metadata,
    providedInvariants: [...args.invariants],
    migrationHash: args.migrationHash,
  }

  return { metadata, ops }
}

/** The eql-3.0.4 baseline that 1.0.0, 1.1.0 and 1.1.1 ship. */
function buildStalePre305Baseline() {
  return rewindShippedBaseline({
    release: '3.0.4',
    bundleDirName: CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
    invariants: INVARIANTS_PRE_305,
    migrationHash: STALE_PRE_305_BASELINE_HASH,
  })
}

/** The eql-3.0.6 baseline that 1.2.0 and 1.2.1 ship. */
function buildStale12Baseline() {
  return rewindShippedBaseline({
    release: '3.0.6',
    bundleDirName: CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
    invariants: INVARIANTS_1_2,
    migrationHash: STALE_1_2_BASELINE_HASH,
  })
}

/**
 * Write a `migrations/cipherstash/` directory exactly as
 * `@cipherstash/stack-prisma@1.0.0`'s seed phase would have left it: the
 * 1.0.0 baseline, the two upgrade edges 1.0.0 shipped (both unchanged by
 * the 3.0.5 release, so the shipped bytes ARE the 1.0.0 bytes), and a
 * head ref demanding only the three 1.0.0 invariants.
 */
async function vendorStalePre305Space(migrationsDir: string): Promise<void> {
  const spaceDir = spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID)
  const stale = buildStalePre305Baseline()

  await emitContractSpaceArtifacts(migrationsDir, CIPHERSTASH_SPACE_ID, {
    contract: descriptorSpace().contractJson,
    contractDts: 'export {};\n',
    headRef: { hash: headRef.hash, invariants: [...INVARIANTS_PRE_305] },
  })

  await writeMigrationPackage(
    join(spaceDir, CIPHERSTASH_V3_BASELINE_MIGRATION_NAME),
    stale.metadata,
    stale.ops,
  )
  for (const dirName of [
    CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
    CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
  ]) {
    await materialiseExtensionMigrationPackageIfMissing(
      spaceDir,
      descriptorPackage(dirName),
    )
  }
}

/**
 * Write a `migrations/cipherstash/` directory exactly as
 * `@cipherstash/stack-prisma@1.2.x`'s seed phase would have left it: the
 * eql-3.0.6 baseline, the four upgrade edges 1.2.x shipped (unchanged since,
 * so the shipped bytes ARE the 1.2.x bytes), and a head ref demanding the
 * five 1.2.x invariants.
 */
async function vendorStale12Space(migrationsDir: string): Promise<void> {
  const spaceDir = spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID)
  const stale = buildStale12Baseline()

  await emitContractSpaceArtifacts(migrationsDir, CIPHERSTASH_SPACE_ID, {
    contract: descriptorSpace().contractJson,
    contractDts: 'export {};\n',
    headRef: { hash: headRef.hash, invariants: [...INVARIANTS_1_2] },
  })

  await writeMigrationPackage(
    join(spaceDir, CIPHERSTASH_V3_BASELINE_MIGRATION_NAME),
    stale.metadata,
    stale.ops,
  )
  for (const dirName of [
    CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
    CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
    CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
    CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
  ]) {
    await materialiseExtensionMigrationPackageIfMissing(
      spaceDir,
      descriptorPackage(dirName),
    )
  }
}

/**
 * The CLI's phase-1 seed, reproduced from its two public primitives —
 * `runContractSpaceSeedPhase` itself is not on `@prisma/orm-toolchain/cli`'s
 * exports map, and `materialiseExtensionMigrationPackageIfMissing`
 * documents this exact mirroring for extension-package tests. Order and
 * semantics match `contract-space-seed-phase.ts`: re-emit the framework-
 * owned artefacts unconditionally, then materialise only MISSING
 * packages.
 */
async function runSeedPhase(migrationsDir: string): Promise<readonly string[]> {
  const space = descriptorSpace()
  await emitContractSpaceArtifacts(migrationsDir, CIPHERSTASH_SPACE_ID, {
    contract: space.contractJson,
    contractDts: 'export {};\n',
    headRef: space.headRef,
  })
  const spaceDir = spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID)
  const written: string[] = []
  for (const pkg of space.migrations) {
    const result = await materialiseExtensionMigrationPackageIfMissing(
      spaceDir,
      pkg,
    )
    if (result.written) written.push(pkg.dirName)
  }
  return written
}

type ApplyPathOutcome =
  | {
      readonly kind: 'ok'
      readonly walkedMigrationDirs: readonly string[]
      readonly providedInvariants: readonly string[]
      readonly pathOps: MigrationOps
      readonly contractSpaceHeadRef: {
        readonly hash: string
        readonly invariants: readonly string[]
      }
    }
  | { readonly kind: 'unreachable' }
  | { readonly kind: 'unsatisfiable'; readonly missing: readonly string[] }

/**
 * Returns the migrations Prisma would run to bring a database to the head.
 * The head is the newest state on disk. The caller describes the database
 * by what its signature records.
 *
 * `applyPath` models Prisma's planner, `computeExtensionSpaceApplyPath`.
 * That function has been private since 8.0.0-rc.29. The model covers the
 * one graph shape this extension ships. The file header says what that
 * shape is and how the model was checked.
 *
 * The planner looks for the shortest route from the database's hash to the
 * head's hash. The route must provide every invariant that the head needs
 * and the database lacks. For this extension, the route is:
 *
 *   - the starting migration, when the database is empty
 *   - then each migration that keeps the head hash and provides an
 *     invariant that is still missing, in `createdAt` order
 *
 * The planner also breaks ties by `createdAt`.
 */
async function applyPath(
  migrationsDir: string,
  marker: {
    readonly hash: string | null
    readonly invariants: readonly string[]
  },
): Promise<ApplyPathOutcome> {
  const spaceDir = spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID)
  const head = JSON.parse(
    await readFile(join(spaceDir, 'refs', 'head.json'), 'utf8'),
  ) as { hash: string; invariants: string[] }
  const { packages, problems } = await readSpace(spaceDir)
  if (problems.length > 0) {
    throw new Error(
      `the space does not load cleanly: ${JSON.stringify(problems)}`,
    )
  }
  for (const pkg of packages) {
    const { from, to } = pkg.metadata
    if (to !== head.hash || (from !== null && from !== head.hash)) {
      throw new Error(
        `${pkg.dirName} goes from ${from} to ${to}: not a graph shape this model covers`,
      )
    }
  }

  const required = new Set(
    head.invariants.filter((id) => !marker.invariants.includes(id)),
  )
  const covered = new Set<string>()
  const path: OnDiskPackage[] = []
  const take = (pkg: OnDiskPackage): void => {
    path.push(pkg)
    for (const id of pkg.metadata.providedInvariants) covered.add(id)
  }

  if (marker.hash === null) {
    const starts = packages.filter((pkg) => pkg.metadata.from === null)
    const start = starts[0]
    if (start === undefined || starts.length !== 1) {
      throw new Error(
        `expected one starting migration, found ${starts.length}: not a graph shape this model covers`,
      )
    }
    take(start)
  } else if (marker.hash !== head.hash) {
    return { kind: 'unreachable' }
  }

  const stayingOnHead = packages
    .filter((pkg) => pkg.metadata.from !== null)
    .sort(
      (a, b) =>
        a.metadata.createdAt.localeCompare(b.metadata.createdAt) ||
        a.metadata.migrationHash.localeCompare(b.metadata.migrationHash),
    )
  for (const pkg of stayingOnHead) {
    const useful = pkg.metadata.providedInvariants.some(
      (id) => required.has(id) && !covered.has(id),
    )
    if (useful) take(pkg)
  }

  const missing = [...required].filter((id) => !covered.has(id))
  if (missing.length > 0) return { kind: 'unsatisfiable', missing }

  return {
    kind: 'ok',
    walkedMigrationDirs: path.map((pkg) => pkg.dirName),
    providedInvariants: [...covered].sort(),
    pathOps: path.flatMap((pkg) => [...pkg.ops]),
    contractSpaceHeadRef: head,
  }
}

function requireOk<T extends { kind: string }>(
  outcome: T,
): Extract<T, { kind: 'ok' }> {
  if (outcome.kind !== 'ok') {
    throw new Error(`expected an applicable path, got "${outcome.kind}"`)
  }
  return outcome as Extract<T, { kind: 'ok' }>
}

let migrationsDir: string
let root: string

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'cipherstash-stale-vendored-'))
  migrationsDir = join(root, 'migrations')
})

afterEach(async () => {
  await rm(root, { recursive: true, force: true })
})

describe('stale vendored migrations/cipherstash/ (generated against 1.0.0 or 1.1.0)', () => {
  it('the fixture IS the published pre-3.0.5 baseline — proved by its content hash', () => {
    // Content addressing turns this into an exact-bytes claim: only that
    // artefact hashes to 1030654387…. If this fails, the fixture is
    // no longer the thing consumers have on disk and every assertion
    // below is about a straw man.
    const stale = buildStalePre305Baseline()
    const { migrationHash: _stored, ...envelope } = stale.metadata
    expect(computeMigrationHash(envelope, stale.ops)).toBe(
      STALE_PRE_305_BASELINE_HASH,
    )
    // …and it is genuinely NOT what the package ships today.
    expect(v3BaselineMetadata.migrationHash).not.toBe(
      STALE_PRE_305_BASELINE_HASH,
    )
    expect(v3BaselineMetadata.migrationHash).toBe(SHIPPED_BASELINE_HASH)
    // The stale bundle is 3.0.4: the old name only. Asserted on the STALE
    // side alone, deliberately — the shipped 3.0.5 bundle carries BOTH names
    // (the new one plus the old restored as a deprecated alias in upstream
    // 142f41d8), so `not.toContain('ste_vec_contains')` is false there and
    // would be the wrong shape of check. What distinguishes the two artefacts
    // is that 3.0.4 has no `jsonb_document_contains` at all.
    const staleSql = stale.ops[0]?.execute[0]?.sql ?? ''
    expect(staleSql).toContain('ste_vec_contains')
    expect(staleSql).not.toContain('jsonb_document_contains')
  })

  it('HEADLINE: the seed phase keeps the stale baseline and reports no problem', async () => {
    // This is the finding. `migrationHash` verifies a package against its
    // OWN bytes, and the vendored 1.0.0 copy is internally intact — so it
    // passes. The seed phase's by-existence skip never rewrites it and
    // never compares it to the descriptor. The upgrade is therefore
    // silent: no hash mismatch, no warning, no mention of the stale
    // directory anywhere in the pipeline.
    await vendorStalePre305Space(migrationsDir)
    const newlyWritten = await runSeedPhase(migrationsDir)

    // Only the 3.0.5, 3.0.6 and 3.1.0 directories are new; the re-emitted
    // baseline is NOT re-materialised over the stale copy.
    expect(newlyWritten).toEqual([
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])

    const spaceDir = spaceMigrationDirectory(
      migrationsDir,
      CIPHERSTASH_SPACE_ID,
    )
    const onDiskBaseline = JSON.parse(
      await readFile(
        join(
          spaceDir,
          CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
          'migration.json',
        ),
        'utf8',
      ),
    ) as { migrationHash: string; providedInvariants: string[] }
    expect(onDiskBaseline.migrationHash).toBe(STALE_PRE_305_BASELINE_HASH)
    expect(onDiskBaseline.providedInvariants).toEqual([...INVARIANTS_PRE_305])

    // The load-time hash check's verdict: clean.
    const { packages, problems } = await readSpace(spaceDir)
    expect(problems).toEqual([])
    expect(packages).toHaveLength(6)

    // …while `refs/head.json` IS overwritten, unconditionally, and now
    // demands an invariant the stale genesis edge does not provide. That
    // asymmetry (head ref refreshed, packages frozen) is the whole
    // failure mode.
    const onDiskHead = JSON.parse(
      await readFile(join(spaceDir, 'refs', 'head.json'), 'utf8'),
    ) as { invariants: string[] }
    expect(onDiskHead.invariants).toEqual([...headRef.invariants])
    expect(onDiskHead.invariants).toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
    )
    expect(onDiskHead.invariants).toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
    )
    expect(onDiskHead.invariants).toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    )
  })

  it('a 1.0.0-era space is NOT silent — its `sha256:` hashes fail to verify', async () => {
    // This case is the opposite of the 1.1.0 case above. It is why the
    // suite pins two generations of old directory. 1.0.0 and 1.1.0 wrote
    // the same install migration bytes. Only the stored hash differs:
    // Prisma Next 0.17 changed the hash format from `sha256:<hex>` to a
    // bare `<hex>`. Prisma recomputes a bare hash over those bytes, and a
    // bare hash never equals a stored value that has a prefix.
    //
    // Prisma therefore reports a directory from 1.0.0. That is the better
    // outcome. Prisma does not report the 1.1.0 directory. This test stops
    // anyone from assuming that Prisma reports every old directory.
    await vendorStalePre305Space(migrationsDir)
    const spaceDir = spaceMigrationDirectory(
      migrationsDir,
      CIPHERSTASH_SPACE_ID,
    )
    const baselineManifest = join(
      spaceDir,
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
      'migration.json',
    )
    // Rewind just the stored digest to what 1.0.0 shipped, leaving every
    // other byte alone — exactly the on-disk state of a space vendored then
    // and never regenerated.
    const asShipped = JSON.parse(await readFile(baselineManifest, 'utf8')) as {
      migrationHash: string
    }
    expect(asShipped.migrationHash).toBe(STALE_PRE_305_BASELINE_HASH)
    await writeFile(
      baselineManifest,
      JSON.stringify(
        { ...asShipped, migrationHash: STALE_1_0_0_BASELINE_HASH_PRE_017 },
        null,
        2,
      ),
      'utf8',
    )

    const { problems } = await readSpace(spaceDir)
    expect(problems).toEqual([
      {
        kind: 'hashMismatch',
        dirName: CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
        stored: STALE_1_0_0_BASELINE_HASH_PRE_017,
        computed: STALE_PRE_305_BASELINE_HASH,
      },
    ])
  })

  it('an existing 1.0.0 / 1.1.x database upgrades correctly — the 3.0.5, 3.0.6 then 3.1.0 edges run', async () => {
    // The changesets' claim: "Your database keeps its markers, so
    // already-applied invariants are not re-run — the only new work is
    // the upgrade edges." Verified here for the consumer who did NOT
    // delete the directory, which is the strictly harder case.
    //
    // ALL THREE upgrade edges run, so the bundle is re-installed three
    // times (3.0.5, then 3.0.6, then 3.1.0). That is the accepted cost of
    // keeping each edge once committed — a database built from main, or on
    // 1.2.x, may already have walked it and recorded its invariant. Correct
    // end state, two redundant bundle installs.
    await vendorStalePre305Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_PRE_305],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    ])
    // The baseline is NOT re-run, so no marker-recorded invariant is
    // re-applied and the stale bundle is never re-installed over 3.1.0.
    // Order matters: 3.1.0 is applied LAST, so it is what the database ends on.
    const ops = asSqlOps(outcome.pathOps)
    expect(ops.map((op) => op.id)).toEqual([
      'cipherstash.upgrade-eql-v3-bundle-3.0.5',
      'cipherstash.upgrade-eql-v3-bundle-3.0.6',
      'cipherstash.upgrade-eql-v3-bundle-3.1.0',
    ])
    expect(ops[0]?.execute[0]?.sql).toContain('eql_v3.jsonb_document_contains')
    expect(ops[1]?.execute[0]?.sql).toContain("SELECT '3.0.6';")
    expect(ops[2]?.execute[0]?.sql).toContain("SELECT '3.1.0';")
  })

  it('a database already at 3.0.5 (built from main) walks only the 3.0.6 and 3.1.0 edges', async () => {
    // The reason the 3.0.5 edge is kept rather than replaced: its invariant
    // may already be on a marker row. Such a database needs only the edges
    // after it.
    await runSeedPhase(migrationsDir)
    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [
          ...INVARIANTS_PRE_305,
          CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
        ],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    ])
  })

  it('…and identically for a consumer who DID follow the instruction', async () => {
    // Deleting `migrations/cipherstash/` and re-running `migration plan`
    // regenerates the directory from the descriptor. For an existing
    // database the plan is the same three edges — so following the
    // instruction costs nothing and changes nothing here. The difference
    // only shows up on a fresh database (next two tests).
    await runSeedPhase(migrationsDir)
    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_PRE_305],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
  })

  it('a database already at the head is a no-op — no upgrade edge re-runs', async () => {
    await runSeedPhase(migrationsDir)
    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...headRef.invariants],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([])
    expect(outcome.pathOps).toEqual([])
  })
})

describe('fresh database: both install paths must converge on eql-3.1.0', () => {
  it('a clean vendored space installs 3.1.0 from the genesis edge alone', async () => {
    await runSeedPhase(migrationsDir)
    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([...headRef.invariants].sort())

    const ops = asSqlOps(outcome.pathOps)
    expect(ops[0]?.execute[0]?.sql).toContain('eql_v3.jsonb_document_contains')
    expect(ops[0]?.execute[0]?.sql).toContain("SELECT '3.1.0';")
    // Every op additive, so `db init`'s additive-only policy accepts it.
    expect(opsRefusedByDbInitPolicy(ops)).toEqual([])
  })

  it('a STALE vendored space still converges on 3.1.0 under `migrate` — but installs the bundle four times', async () => {
    // `prisma db migrate` allows every operation class. It can therefore
    // apply the 3.0.5, 3.0.6, and 3.1.0 upgrade migrations. Their class is
    // `data`. The database ends in the correct state.
    //
    // The cost is that EQL is installed four times. The old install
    // migration installs eql-3.0.4. The upgrades then install eql-3.0.5,
    // eql-3.0.6, and eql-3.1.0 over it. This works because the EQL SQL is
    // safe to install again.
    await vendorStalePre305Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([...headRef.invariants].sort())

    const ops = asSqlOps(outcome.pathOps)
    const bundleSql = ops
      .flatMap((op) => op.execute.map((step) => step.sql))
      .filter((sql) => sql.length > 0)
    expect(bundleSql).toHaveLength(4)
    expect(bundleSql[0]).toContain('ste_vec_contains')
    expect(bundleSql[0]).not.toContain('jsonb_document_contains')
    expect(bundleSql[1]).toContain("SELECT '3.0.5';")
    expect(bundleSql[2]).toContain("SELECT '3.0.6';")
    expect(bundleSql[3]).toContain("SELECT '3.1.0';")
  })

  it('DEFECT: a STALE vendored space breaks `db init`, and the refusal never names the stale directory', async () => {
    // `db init` runs additive-only. The stale genesis edge provides three
    // of the six head-ref invariants, so the planner has to reach for the
    // data-classed 3.0.5, 3.0.6 and 3.1.0 self-edges — and the runner then
    // refuses the run on the first of them with a POLICY_VIOLATION naming
    // only an operation id.
    //
    // Pinned because it is the one path where ignoring the changeset's
    // "Action required" note actually fails, and because the message a
    // consumer sees is UNRELATED to the cause: nothing in it mentions the
    // vendored directory, the baseline re-emit, or the remedy. There is
    // no in-package lever to improve it — the text is produced by
    // `@prisma/orm-target-postgres`'s `enforcePolicyCompatibility`, and
    // the operation id it interpolates is frozen inside a published,
    // content-addressed artefact. If this test starts failing because a
    // framework upgrade made the refusal self-describing, delete it.
    await vendorStalePre305Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    const ops = asSqlOps(outcome.pathOps)
    expect(opsRefusedByDbInitPolicy(ops)).toEqual([
      'cipherstash.upgrade-eql-v3-bundle-3.0.5',
      'cipherstash.upgrade-eql-v3-bundle-3.0.6',
      'cipherstash.upgrade-eql-v3-bundle-3.1.0',
    ])

    // The exact refusal the user reads, reconstructed from the target's
    // template. It names an op id and a class; it does not name the
    // problem or the remedy.
    const refused = ops.find((op) => op.operationClass !== 'additive')
    const message = `Operation ${refused?.id} has class "${refused?.operationClass}" which is not allowed by policy.`
    expect(message).toBe(
      'Operation cipherstash.upgrade-eql-v3-bundle-3.0.5 has class "data" which is not allowed by policy.',
    )
    expect(message).not.toContain('migrations/cipherstash')
    expect(message).not.toContain('migration plan')

    // Since the message cannot be improved from inside this package, the
    // SHIPPED DOCS have to carry the bridge from that exact string to the
    // remedy. Pinned so they cannot drift apart: a user's only route from the
    // error to the fix is pasting it into a search.
    //
    // BOTH of them, and the skill is the one that was missed. The README ships
    // in the npm tarball and is read by a human who hit the error. `skills/`
    // ships inside the `stash` tarball and `installSkills()` copies it into the
    // user's `.claude/skills/` — so it is what an AGENT reads, and an agent
    // driving `db init` in a repo upgraded from 1.0.0 hits this refusal with no
    // route out of it. Nothing type-checks either file; this assertion is the
    // only thing holding the pair to the planner's real message.
    // `test/v3` -> `test` -> `stack-prisma` -> `packages` -> `typescript`
    // -> `languages` -> root.
    const repoRoot = join(
      dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      '..',
      '..',
      '..',
      '..',
    )
    const shipped = {
      'languages/typescript/packages/stack-prisma/README.md': await readFile(
        join(repoRoot, 'languages/typescript/packages/stack-prisma/README.md'),
        'utf8',
      ),
      'skills/stash-prisma/SKILL.md': await readFile(
        join(repoRoot, 'skills/stash-prisma/SKILL.md'),
        'utf8',
      ),
    }
    for (const [file, body] of Object.entries(shipped)) {
      expect(body, `${file} does not name the refusal`).toContain(message)
      expect(body, `${file} does not carry the remedy`).toContain(
        'rm -rf migrations/cipherstash',
      )
      expect(
        body,
        `${file} does not name the command that vendors it`,
      ).toContain('prisma migration plan')
    }
  })

  it('the same fresh `db init` succeeds once the instruction is followed', async () => {
    // Deleting the directory and re-running the seed phase is the whole
    // remedy: the regenerated genesis edge carries all six invariants as
    // additive ops, so nothing outside the policy is ever planned.
    await vendorStalePre305Space(migrationsDir)
    await rm(spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID), {
      recursive: true,
      force: true,
    })
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    const ops = asSqlOps(outcome.pathOps)
    expect(opsRefusedByDbInitPolicy(ops)).toEqual([])
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    ])
  })
})

/**
 * Two commands run the seed phase. On Prisma 8, `prisma contract emit` and
 * `prisma migration plan` both call `runContractSpaceSeedPhase`. We saw
 * this on 8.0.0-rc.28 and 8.0.0-rc.29: an emit on a 1.2.x directory writes
 * the 3.1.0 directory and rewrites `refs/head.json`.
 *
 * `migrate`, `db init`, and `db update` plan from the files on disk. Take a
 * project that upgrades the package and runs `migrate` without an emit or a
 * plan first. Nothing writes the new directory or rewrites
 * `refs/head.json`.
 *
 * The 3.0.5 re-emit did not cause this. The 3.0.2 and 3.0.4 upgrades only
 * added a directory, and they had the same gap. The changeset's sentence about
 * "re-install through this edge on the next `prisma db migrate`" gets this
 * case wrong. This case is also the only one in this file where Prisma
 * gives no error.
 */
describe('no seed phase run: the 3.0.5 / 3.0.6 / 3.1.0 upgrades are silently invisible', () => {
  it('`migrate` against an existing 1.0.0 database is a no-op — neither upgrade applies', async () => {
    await vendorStalePre305Space(migrationsDir)
    // deliberately NO runSeedPhase — the user ran `migrate`, not `plan`

    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_PRE_305],
      }),
    )
    // No error, no warning, no work: the on-disk head ref still demands
    // only the three 1.0.0 invariants, which the marker already has.
    expect(outcome.walkedMigrationDirs).toEqual([])
    expect(outcome.pathOps).toEqual([])
    expect(outcome.contractSpaceHeadRef.invariants).not.toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle305,
    )
    expect(outcome.contractSpaceHeadRef.invariants).not.toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle306,
    )
    expect(outcome.contractSpaceHeadRef.invariants).not.toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    )
  })

  it('`db init` against a fresh database silently installs eql-3.0.4', async () => {
    await vendorStalePre305Space(migrationsDir)
    // deliberately NO runSeedPhase

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    const ops = asSqlOps(outcome.pathOps)
    // Succeeds — every op is additive, so `db init`'s policy is happy…
    expect(opsRefusedByDbInitPolicy(ops)).toEqual([])
    // …and the database lands on the PREVIOUS bundle, with the marker
    // recording three invariants rather than six.
    expect(ops[0]?.execute[0]?.sql).toContain('ste_vec_contains')
    expect(ops[0]?.execute[0]?.sql).not.toContain('jsonb_document_contains')
    expect(outcome.providedInvariants).toEqual([...INVARIANTS_PRE_305].sort())
  })
})

/**
 * The same failure mode one generation on. 1.2.0 and 1.2.1 ship the eql-3.0.6
 * baseline `2fdc7caf…`, which the eql-3.1.0 re-emit replaces. A 1.2.x space
 * is stale-but-intact exactly as a 1.1.x one is, so the same silence, the
 * same `db init` refusal and the same remedy apply — only the edge that
 * trips the refusal differs.
 */
describe('stale vendored migrations/cipherstash/ (generated against 1.2.x)', () => {
  it('the fixture IS the published 1.2.x baseline — proved by its content hash', () => {
    const stale = buildStale12Baseline()
    const { migrationHash: _stored, ...envelope } = stale.metadata
    expect(computeMigrationHash(envelope, stale.ops)).toBe(
      STALE_1_2_BASELINE_HASH,
    )
    expect(v3BaselineMetadata.migrationHash).not.toBe(STALE_1_2_BASELINE_HASH)
    expect(v3BaselineMetadata.migrationHash).toBe(SHIPPED_BASELINE_HASH)
    expect(stale.ops[0]?.execute[0]?.sql).toContain("SELECT '3.0.6';")
  })

  it('the seed phase keeps the stale 1.2.x baseline, adds only the 3.1.0 edge, and reports no problem', async () => {
    await vendorStale12Space(migrationsDir)
    const newlyWritten = await runSeedPhase(migrationsDir)
    expect(newlyWritten).toEqual([CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME])

    const spaceDir = spaceMigrationDirectory(
      migrationsDir,
      CIPHERSTASH_SPACE_ID,
    )
    const onDiskBaseline = JSON.parse(
      await readFile(
        join(
          spaceDir,
          CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
          'migration.json',
        ),
        'utf8',
      ),
    ) as { migrationHash: string }
    expect(onDiskBaseline.migrationHash).toBe(STALE_1_2_BASELINE_HASH)

    const { problems } = await readSpace(spaceDir)
    expect(problems).toEqual([])
  })

  it('an existing 1.2.x database walks only the 3.1.0 edge', async () => {
    await vendorStale12Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_1_2],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    const ops = asSqlOps(outcome.pathOps)
    expect(ops.map((op) => op.id)).toEqual([
      'cipherstash.upgrade-eql-v3-bundle-3.1.0',
    ])
    expect(ops[0]?.execute[0]?.sql).toContain("SELECT '3.1.0';")
  })

  it('…and identically for a 1.2.x consumer who DID follow the instruction', async () => {
    await vendorStale12Space(migrationsDir)
    await rm(spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID), {
      recursive: true,
      force: true,
    })
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_1_2],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    ])
  })

  it('a fresh database under `migrate` converges on 3.1.0, installing the bundle twice', async () => {
    await vendorStale12Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
    ])
    expect(outcome.providedInvariants).toEqual([...headRef.invariants].sort())
    const bundleSql = asSqlOps(outcome.pathOps)
      .flatMap((op) => op.execute.map((step) => step.sql))
      .filter((sql) => sql.length > 0)
    expect(bundleSql).toHaveLength(2)
    expect(bundleSql[0]).toContain("SELECT '3.0.6';")
    expect(bundleSql[1]).toContain("SELECT '3.1.0';")
  })

  it('DEFECT: a fresh `db init` is refused on the 3.1.0 edge, and the shipped docs name that refusal', async () => {
    // The 1.1.x refusal above names the 3.0.5 edge; a 1.2.x space carries
    // the 3.0.5 and 3.0.6 invariants on its genesis edge, so the first
    // data-classed edge the planner needs is 3.1.0's. Both strings must be
    // in the README and the skill, because the error is the only thing a
    // user or an agent can search for.
    await vendorStale12Space(migrationsDir)
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    const ops = asSqlOps(outcome.pathOps)
    expect(opsRefusedByDbInitPolicy(ops)).toEqual([
      'cipherstash.upgrade-eql-v3-bundle-3.1.0',
    ])
    const refused = ops.find((op) => op.operationClass !== 'additive')
    const message = `Operation ${refused?.id} has class "${refused?.operationClass}" which is not allowed by policy.`
    expect(message).toBe(
      'Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is not allowed by policy.',
    )

    // `test/v3` -> `test` -> `stack-prisma` -> `packages` -> `typescript`
    // -> `languages` -> root.
    const repoRoot = join(
      dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      '..',
      '..',
      '..',
      '..',
    )
    for (const file of [
      'languages/typescript/packages/stack-prisma/README.md',
      'skills/stash-prisma/SKILL.md',
    ]) {
      const body = await readFile(join(repoRoot, file), 'utf8')
      expect(body, `${file} does not name the refusal`).toContain(message)
    }
  })

  it('the same fresh `db init` succeeds once the instruction is followed', async () => {
    await vendorStale12Space(migrationsDir)
    await rm(spaceMigrationDirectory(migrationsDir, CIPHERSTASH_SPACE_ID), {
      recursive: true,
      force: true,
    })
    await runSeedPhase(migrationsDir)

    const outcome = requireOk(
      await applyPath(migrationsDir, { hash: null, invariants: [] }),
    )
    expect(opsRefusedByDbInitPolicy(asSqlOps(outcome.pathOps))).toEqual([])
    expect(outcome.walkedMigrationDirs).toEqual([
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
    ])
  })

  it('without a seed phase, `migrate` against a 1.2.x database is a silent no-op', async () => {
    await vendorStale12Space(migrationsDir)
    const outcome = requireOk(
      await applyPath(migrationsDir, {
        hash: headRef.hash,
        invariants: [...INVARIANTS_1_2],
      }),
    )
    expect(outcome.walkedMigrationDirs).toEqual([])
    expect(outcome.contractSpaceHeadRef.invariants).not.toContain(
      CIPHERSTASH_V3_INVARIANTS.upgradeBundle310,
    )
  })
})

/**
 * SHIPPED PROSE, pinned the same way the `db init` refusal above is pinned.
 *
 * `skills/` is copied into the `stash` npm tarball by `languages/typescript/packages/cli`'s build,
 * and `installSkills()` copies it from there into a customer's
 * `.claude/skills/` — so a wrong sentence in one is wrong guidance in someone
 * else's codebase. Nothing type-checks these files and no linter reads them;
 * the claims below were each verified false against this repo in review, and
 * this block is the only thing stopping them coming back.
 *
 * It lives in `@cipherstash/stack-prisma` for the same reason the assertion
 * above does: this package's suite is offline, deterministic, and already
 * reaches the repo root to hold shipped docs to a fact.
 */
describe('shipped skills: claims verified false, which must not come back', () => {
  // `test/v3` -> `test` -> `stack-prisma` -> `packages` -> `typescript`
  // -> `languages` -> root.
  const repoRoot = join(
    dirname(fileURLToPath(import.meta.url)),
    '..',
    '..',
    '..',
    '..',
    '..',
    '..',
  )
  const skillsDir = join(repoRoot, 'skills')

  /** Every shipped `SKILL.md`, keyed by repo-relative path, whitespace
   * normalised — these files are hard-wrapped, so a claim spans lines. */
  const readShippedSkills = async (): Promise<Record<string, string>> => {
    const dirs = (await readdir(skillsDir, { withFileTypes: true }))
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
    const bodies = await Promise.all(
      dirs.map(async (name) =>
        (await readFile(join(skillsDir, name, 'SKILL.md'), 'utf8')).replace(
          /\s+/g,
          ' ',
        ),
      ),
    )
    return Object.fromEntries(
      dirs.map((name, i) => [`skills/${name}/SKILL.md`, bodies[i] as string]),
    )
  }

  it('no skill claims the CLI pins an exact `@cipherstash/eql` version', async () => {
    // `languages/typescript/packages/cli` depends on the workspace package.
    // The CLI therefore packs whichever EQL version the release resolves.
    // Customers get a narrower guarantee than "pinned":
    //
    //   - One `stash` release contains one resolved EQL bundle.
    //   - A database is on whichever bundle was last applied to it.
    //   - The Prisma adapter installs and upgrades the bundle through its
    //     own migrations, without the CLI. This package's `migrations/` has
    //     several upgrade migrations because databases are on different
    //     bundles.
    //
    // The test allows "the pinned bundle" and "pinned EQL v3 SQL" in
    // `stash-cli` on purpose. Both describe the one resolved bundle that a
    // CLI build ships. That is true whatever form the specifier has.
    for (const [file, body] of Object.entries(await readShippedSkills())) {
      // The check reads one sentence at a time. Other skills correctly
      // advise pinning an exact version, and the check must not fail on
      // that advice. `stash-edge` gives it for Deno specifiers.
      // `stash-supply-chain-security` gives it for the `optionalDependencies`
      // of the FFI wrapper.
      const pinsTheBundle = body
        .split(/(?<=\.)\s+/)
        .filter(
          (sentence) =>
            /\bpins?\b/i.test(sentence) &&
            /exact version/i.test(sentence) &&
            /@cipherstash\/eql|\bEQL\b|\bbundle\b/i.test(sentence),
        )
      expect(pinsTheBundle, `${file} pins an exact EQL version`).toEqual([])
      expect(
        /only ever on one bundle/i.test(body),
        `${file} claims a database is only ever on one bundle`,
      ).toBe(false)
    }
  })

  it('no skill sends the reader to an "EQL skill" that ships from nowhere', async () => {
    // The claim was that an EQL skill "ships from encrypt-query-language
    // alongside the bundle it documents". No such artifact exists in either
    // repository: the published package's file allowlist is dist + README,
    // and this repo's `skills/` has no EQL entry. Both preconditions are
    // asserted here so that publishing a real EQL skill fails this test
    // rather than silently leaving the pointer wrong.
    const eqlManifest = JSON.parse(
      await readFile(
        join(repoRoot, 'packages/eql/packages/eql/package.json'),
        'utf8',
      ),
    ) as { files: string[] }
    expect(eqlManifest.files).toEqual(['dist', 'README.md'])
    const skillDirs = await readdir(skillsDir)
    expect(skillDirs.filter((name) => /eql/i.test(name))).toEqual([])

    for (const [file, body] of Object.entries(await readShippedSkills())) {
      expect(
        /\bthe EQL skill\b/i.test(body),
        `${file} cites an EQL skill`,
      ).toBe(false)
    }
  })

  it('`stash-postgres` names `encrypt-query-language` only for publishing', async () => {
    // SECURITY.md: the absorbed packages "are still *published* from
    // cipherstash/encrypt-query-language ... Their source, issues, and
    // security reports belong here." So publishing is the ONE thing that
    // repository still owns, and a sentence naming it for anything else —
    // where EQL is developed, where the operator set lives, where operator
    // bugs get filed — sends the reader to the wrong place.
    //
    // Scoped to this skill: it is the one the finding was verified against.
    // `stash-encryption`'s two mentions (an upstream issue link and the EQL
    // 2.3.1 SQL release) are both defensible and are not this test's business.
    const body = await readFile(
      join(repoRoot, 'skills/stash-postgres/SKILL.md'),
      'utf8',
    )
    const sentences = body
      .replace(/\s+/g, ' ')
      .split(/(?<=\.)\s+/)
      .filter((sentence) => sentence.includes('encrypt-query-language'))
    expect(sentences.length).toBeGreaterThan(0)
    for (const sentence of sentences) {
      expect(
        /publish|ships? as|shipped as|release/i.test(sentence),
        `non-publishing mention of encrypt-query-language: ${sentence}`,
      ).toBe(true)
    }
    // …and the reader is told where the source actually is.
    expect(body).toContain('packages/eql/')
    expect(body).toContain('cipherstash/stack')
  })

  it('`stash-prisma` warns about the index cascade where it hands out the recipe', async () => {
    // The mechanism is documented correctly in `stash-indexing`, but the
    // Prisma reader gets the `rawSql` index recipe here and never goes there.
    // The recipe and the warning have to be in the SAME section.
    const body = await readFile(
      join(repoRoot, 'skills/stash-prisma/SKILL.md'),
      'utf8',
    )
    const section = body
      .split('\n## ')
      .find((part) => part.startsWith('Indexing encrypted columns'))
    expect(section, 'no "Indexing encrypted columns" section').toBeDefined()
    const indexing = (section as string).replace(/\s+/g, ' ')
    expect(indexing).toContain('CREATE INDEX')
    expect(
      indexing,
      'the recipe does not say an EQL upgrade drops these indexes',
    ).toContain('DROP SCHEMA IF EXISTS eql_v3 CASCADE')
    expect(
      indexing,
      'the recipe does not point at the canonical source',
    ).toContain('stash-indexing')
  })
})
