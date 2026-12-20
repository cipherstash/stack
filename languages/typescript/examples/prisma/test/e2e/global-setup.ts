/**
 * Vitest `globalSetup` for the cipherstash end-to-end (e2e) harness. The
 * harness uses a live Postgres database, EQL, and ZeroKMS. The setup runs
 * once, at the start of the whole e2e run, and does four things:
 *
 *   1. Loads the example app's `.env` into `process.env`. Test workers
 *      then inherit the `CS_*` credentials, and the `DATABASE_URL` that
 *      the setup overrides below.
 *   2. Checks that the harness's Postgres container is reachable. The
 *      developer starts it with
 *      `docker compose -f test/e2e/docker-compose.yml up -d`. The harness
 *      does not run Docker. If the container is not up, the harness
 *      reports an error that says what to do.
 *   3. Applies the example app's migrations to the harness database.
 *      The cipherstash baseline installs the EQL v3 bundle. The
 *      application migration creates the `users` table, whose columns
 *      use the `public.eql_v3_*` domains. EQL v3 needs no search config
 *      for each column. The apply is idempotent because of the migration
 *      marker, so a second run on the same container changes nothing.
 *   4. Truncates the `users` table, so each harness start has no rows.
 *      Each test file seeds its own data, with ID prefixes specific to
 *      the file. The truncate stops rows from one full run of the suite
 *      reaching the next.
 *
 * The setup has no teardown. The developer controls the container:
 * `docker compose -f test/e2e/docker-compose.yml down` from
 * `languages/typescript/examples/prisma` stops it.
 */

import { type SpawnSyncReturns, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { config as loadDotenv } from 'dotenv'
import { dirname, join, resolve } from 'pathe'

const HARNESS_DATABASE_URL =
  'postgres://cipherstash:cipherstash@localhost:54329/cipherstash_e2e'
const POSTGRES_CONTAINER = 'cipherstash-e2e-postgres'

const PG_ISREADY_TIMEOUT_MS = 10_000
const MIGRATION_APPLY_TIMEOUT_MS = 120_000
const TRUNCATE_TIMEOUT_MS = 10_000

function describeSpawnFailure(
  label: string,
  result: SpawnSyncReturns<Buffer>,
  hint?: string,
): string {
  const lines = [`cipherstash e2e harness: ${label} failed.`]
  if (result.error) {
    lines.push(`  spawn error: ${result.error.message}`)
  }
  if (result.signal) {
    lines.push(`  killed by signal: ${result.signal}`)
  }
  if (typeof result.status === 'number') {
    lines.push(`  exit status: ${result.status}`)
  } else if (!result.error && !result.signal) {
    lines.push('  exit status: <unknown>')
  }
  const stderr = result.stderr?.toString().trim()
  const stdout = result.stdout?.toString().trim()
  if (stderr) lines.push(`--- stderr ---\n${stderr}`)
  if (stdout) lines.push(`--- stdout ---\n${stdout}`)
  if (hint) lines.push(hint)
  return lines.join('\n')
}

export default async function setup(): Promise<() => Promise<void>> {
  const exampleDir = resolve(
    dirname(fileURLToPath(import.meta.url)),
    '..',
    '..',
  )

  loadDotenv({ path: resolve(exampleDir, '.env') })

  // Credentials come from either `.env` (`CS_*` variables) or the local
  // CipherStash profile written by `stash auth login` (device-code flow;
  // `~/.cipherstash`). The stack client resolves both — this gate only
  // exists to fail fast with an actionable message when neither is present.
  const hasProfile = existsSync(join(homedir(), '.cipherstash'))
  if (!process.env['CS_WORKSPACE_CRN'] && !hasProfile) {
    throw new Error(
      'cipherstash e2e harness: no CipherStash credentials found. Either ' +
        'populate `.env` (see `.env.example`) with a ZeroKMS workspace and ' +
        'the three companion credentials, or log in once with ' +
        '`stash auth login` (device-code flow) before running `pnpm test:e2e`.',
    )
  }

  const pgIsReady = spawnSync(
    'docker',
    [
      'exec',
      POSTGRES_CONTAINER,
      'pg_isready',
      '-U',
      'cipherstash',
      '-d',
      'cipherstash_e2e',
    ],
    { stdio: 'pipe', timeout: PG_ISREADY_TIMEOUT_MS },
  )
  if (pgIsReady.error || pgIsReady.signal || pgIsReady.status !== 0) {
    throw new Error(
      describeSpawnFailure(
        `container \`${POSTGRES_CONTAINER}\` is not running or not accepting connections`,
        pgIsReady,
        'Bring it up with:\n' +
          '  docker compose -f test/e2e/docker-compose.yml up -d\n' +
          '(from `languages/typescript/examples/prisma`).',
      ),
    )
  }

  // Override DATABASE_URL so the CLI and the test workers both point
  // at the harness container, not the developer's `.env` value (which
  // is for the `pnpm start` demo loop).
  process.env['DATABASE_URL'] = HARNESS_DATABASE_URL

  const apply = spawnSync(
    'pnpm',
    // `--no-advance-ref`: a throwaway test database must not move the `db`
    // ref that the example's next `migration plan` starts from.
    ['exec', 'prisma', 'db', 'migrate', '--no-advance-ref', '--yes'],
    {
      cwd: exampleDir,
      stdio: 'pipe',
      env: process.env,
      timeout: MIGRATION_APPLY_TIMEOUT_MS,
    },
  )
  if (apply.error || apply.signal || apply.status !== 0) {
    throw new Error(describeSpawnFailure('`prisma db migrate`', apply))
  }

  // Clean slate for the suite. The `users` table is the only data-bearing
  // application table; the EQL bundle state (`eql_v2_configuration`,
  // the `public.eql_v3_*` domains, the `eql_v3` schema, etc.)
  // are state we want to keep.
  const truncate = spawnSync(
    'docker',
    [
      'exec',
      POSTGRES_CONTAINER,
      'psql',
      '-U',
      'cipherstash',
      '-d',
      'cipherstash_e2e',
      '-c',
      'TRUNCATE TABLE users',
    ],
    { stdio: 'pipe', timeout: TRUNCATE_TIMEOUT_MS },
  )
  if (truncate.error || truncate.signal || truncate.status !== 0) {
    throw new Error(describeSpawnFailure('TRUNCATE TABLE users', truncate))
  }

  return async () => {}
}
