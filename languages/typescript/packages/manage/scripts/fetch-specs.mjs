#!/usr/bin/env node
/**
 * Refreshes the OpenAPI snapshots in `openapi/` from the live services.
 *
 *   node scripts/fetch-specs.mjs
 *
 * Run `pnpm run codegen` afterwards. If upstream added an operation, codegen
 * stops until `openapi/surface.mjs` classifies it.
 *
 * Every region serves the same document, so one region is enough. Override the
 * host with MANAGE_SPEC_REGION (for example `ap-southeast-2.aws`).
 */
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = join(root, '..', '..', '..', '..')
const region = process.env.MANAGE_SPEC_REGION ?? 'us-west-1.aws'

const sources = {
  cts: `https://${region}.cts.cipherstashmanaged.net/api/openapi.json`,
  zerokms: `https://${region}.zerokms.cipherstashmanaged.net/api/openapi.json`,
}

// Every document is fetched and checked before any is written, so a failure
// leaves both snapshots as they were and never one new beside one old.
const fetched = []
for (const [service, url] of Object.entries(sources)) {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000) })
  if (!response.ok) {
    throw new Error(`${url} answered ${response.status}; nothing was written`)
  }
  const document = await response.json()
  if (typeof document.openapi !== 'string' || document.paths === undefined) {
    throw new Error(
      `${url} did not return an OpenAPI document; nothing was written`,
    )
  }
  fetched.push({
    service,
    document,
    path: join(root, 'openapi', `${service}.json`),
  })
}

for (const { service, document, path } of fetched) {
  writeFileSync(path, `${JSON.stringify(document, null, 2)}\n`)
  console.log(
    `${service}: ${document.info?.title} ${document.info?.version} -> openapi/${service}.json`,
  )
}

// The snapshots are checked by Biome with the rest of the repository, so
// they are written in its format: a refresh with no upstream change is then
// no change at all.
const format = spawnSync(
  'pnpm',
  [
    'exec',
    'biome',
    'format',
    '--write',
    ...fetched.map(({ path }) => relative(repoRoot, path)),
  ],
  { cwd: repoRoot, stdio: 'inherit' },
)
if (format.status !== 0) {
  throw new Error('biome format failed on the written snapshots')
}
