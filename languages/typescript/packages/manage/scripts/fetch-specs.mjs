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
import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const region = process.env.MANAGE_SPEC_REGION ?? 'us-west-1.aws'

const sources = {
  cts: `https://${region}.cts.cipherstashmanaged.net/api/openapi.json`,
  zerokms: `https://${region}.zerokms.cipherstashmanaged.net/api/openapi.json`,
}

for (const [service, url] of Object.entries(sources)) {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000) })
  if (!response.ok) {
    throw new Error(`${url} answered ${response.status}`)
  }
  const document = await response.json()
  if (typeof document.openapi !== 'string' || document.paths === undefined) {
    throw new Error(`${url} did not return an OpenAPI document`)
  }
  const path = join(root, 'openapi', `${service}.json`)
  // Two-space JSON with a trailing newline, so a refresh diffs line by line.
  writeFileSync(path, `${JSON.stringify(document, null, 2)}\n`)
  console.log(
    `${service}: ${document.info?.title} ${document.info?.version} -> openapi/${service}.json`,
  )
}
