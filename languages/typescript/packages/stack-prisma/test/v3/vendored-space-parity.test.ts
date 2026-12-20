/**
 * The example app's vendored copy of the cipherstash contract space must
 * be byte-identical to the artefacts this package publishes. The copy is
 * in `languages/typescript/examples/prisma/migrations/cipherstash/`.
 *
 * The seed phase of the CLI copies the descriptor's migration packages
 * into a consumer repo only when they are missing. The seed phase never
 * refreshes an existing directory. If a vendored copy differs from the
 * package, every later `migration plan` fails with `PN-MIG-5002`.
 *
 * The example is our consumer inside this repo. This test fails in CI
 * when the example's copy differs, or has a directory left over from an
 * earlier package version. Without the test, the next person to run
 * `plan` finds the failure.
 *
 * The design depends on byte parity (see
 * `src/migration/eql-bundle-v3.ts`). The SQL is embedded and verified by
 * digest at emit. The descriptor passes the artefacts on unchanged. The
 * seed phase therefore writes copies identical to the files committed in
 * this package.
 *
 * If this test fails after you change the package's migrations on
 * purpose, regenerate the example's copy:
 *
 *   cd languages/typescript/examples/prisma && rm -rf migrations/cipherstash \
 *     && pnpm exec prisma migration plan --name sync
 *
 * Then delete the app-space directory that `plan` created. Because the
 * copies are byte-identical, you can instead copy each `migration.json`
 * and `ops.json` pair from the package with `cp`.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))
const packageRoot = join(here, '..', '..')
const packageMigrationsDir = join(packageRoot, 'migrations')
const vendoredDir = join(
  packageRoot,
  '..',
  '..',
  'examples',
  'prisma',
  'migrations',
  'cipherstash',
)

function migrationDirNames(root: string): string[] {
  return readdirSync(root, { withFileTypes: true })
    .filter(
      (entry) =>
        entry.isDirectory() &&
        entry.name !== 'refs' &&
        // The content-addressed contract store (0.17 layout) is not a
        // migration package. It sits beside the package's migration dirs,
        // but in a consumer repo it sits at the migrations ROOT (shared
        // across spaces), so it is never part of the vendored space dir.
        entry.name !== 'snapshots',
    )
    .map((entry) => entry.name)
    .sort()
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8'))
}

describe('example vendored cipherstash space parity', () => {
  it('the example vendors exactly the migration set this package ships — no extras, no gaps', () => {
    expect(existsSync(vendoredDir)).toBe(true)
    // An extra vendored directory is a stale leftover from an earlier
    // package version (the class that wedged the example before the
    // baked-artefact design); a missing one means the seed phase has not
    // been re-run after adding a migration here.
    expect(migrationDirNames(vendoredDir)).toEqual(
      migrationDirNames(packageMigrationsDir),
    )
  })

  it('every vendored migration package is byte-identical to the shipped artefact', () => {
    for (const dirName of migrationDirNames(packageMigrationsDir)) {
      for (const file of ['migration.json', 'ops.json']) {
        const shipped = readFileSync(
          join(packageMigrationsDir, dirName, file),
          'utf8',
        )
        const vendored = readFileSync(join(vendoredDir, dirName, file), 'utf8')
        expect(vendored, `${dirName}/${file}`).toBe(shipped)
      }
    }
  })

  it('the vendored head ref and contract agree with the shipped artefacts', () => {
    // head.json / contract.json are re-serialised through canonicalizeJson
    // by the seed phase, so compare parsed content rather than bytes.
    const shippedHead = readJson(
      join(packageMigrationsDir, 'refs', 'head.json'),
    ) as { hash: string; invariants: string[] }
    const vendoredHead = readJson(join(vendoredDir, 'refs', 'head.json')) as {
      hash: string
      invariants: string[]
    }
    expect(vendoredHead.hash).toBe(shippedHead.hash)
    expect([...vendoredHead.invariants].sort()).toEqual(
      [...shippedHead.invariants].sort(),
    )

    // Since the 0.17 snapshot-store layout, the vendored space carries no
    // per-space contract.json — the contract the head ref names resolves
    // through the consumer root's content-addressed store,
    // `migrations/snapshots/<hash>/contract.json`.
    const shippedContract = readJson(join(packageRoot, 'src', 'contract.json'))
    const vendoredContract = readJson(
      join(vendoredDir, '..', 'snapshots', vendoredHead.hash, 'contract.json'),
    )
    expect(vendoredContract).toEqual(shippedContract)
  })
})
