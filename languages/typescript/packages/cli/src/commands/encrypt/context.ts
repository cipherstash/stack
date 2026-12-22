import fs from 'node:fs'
import path from 'node:path'
import type { EncryptionClient } from '@cipherstash/stack/encryption'
import { detectPrismaProject } from '@/commands/db/detect.js'
import {
  loadStashConfig,
  type ResolvedStashConfig,
  requireUsableEncryptConfig,
} from '@/config/index.js'

/**
 * Structural shape of `@cipherstash/stack`'s `EncryptedTable` class.
 * Duck-typed so we don't need to `instanceof` across module boundaries
 * (which is fragile with dual CJS/ESM).
 */
export interface EncryptedTableLike {
  readonly tableName: string
  build(): { tableName: string; columns: Record<string, unknown> }
}

/**
 * Everything the encrypt commands need to do real work: resolved stash
 * config, the user's initialised encryption client, and a table-name-keyed
 * map of every `EncryptedTable` exported from the client file.
 */
export interface EncryptionContext {
  stashConfig: ResolvedStashConfig
  client: EncryptionClient
  tables: Map<string, EncryptedTableLike>
}

/**
 * Load `stash.config.ts`, dynamic-import the user's encryption client file
 * via jiti, and harvest:
 *
 * 1. The initialised `EncryptionClient` — detected by duck-typing any
 *    export that exposes a `getEncryptConfig()` method.
 * 2. Every `EncryptedTable` — detected by the pair of `tableName: string`
 *    and `build(): …` properties. Keyed by `tableName`.
 *
 * Both are needed by the backfill runner: the client to call
 * `bulkEncryptModels`, and the table schema to pass as the second arg.
 *
 * Exits the process with code `1` on any load error — the same hard-fail
 * behaviour `loadStashConfig` / `loadEncryptConfig` already use elsewhere
 * in the CLI.
 */
export async function loadEncryptionContext(): Promise<EncryptionContext> {
  const stashConfig = await loadStashConfig()
  const resolvedPath = path.resolve(process.cwd(), stashConfig.client)

  if (!fs.existsSync(resolvedPath)) {
    // A Prisma 8 project has no hand-written encryption client. The schema
    // is in the emitted `contract.json`, and the runtime derives it with
    // `cipherstashFromStack`. Derive it the same way here, so the encrypt
    // commands work without users writing a bridge file.
    const derived = await tryLoadPrismaNextContext(stashConfig)
    if (derived) return derived

    console.error(
      `Error: Encrypt client file not found at ${resolvedPath}\n\nCheck the "client" path in your stash.config.ts.`,
    )
    process.exit(1)
  }

  const { createJiti } = await import('jiti')
  const jiti = createJiti(resolvedPath, { interopDefault: true })

  let moduleExports: Record<string, unknown>
  try {
    moduleExports = (await jiti.import(resolvedPath)) as Record<string, unknown>
  } catch (error) {
    console.error(
      `Error: Failed to load encrypt client file at ${resolvedPath}\n`,
    )
    console.error(error)
    process.exit(1)
  }

  let client: EncryptionClient | undefined
  const tables = new Map<string, EncryptedTableLike>()
  const drizzleCandidates: unknown[] = []

  const DRIZZLE_NAME_SYMBOL = Symbol.for('drizzle:Name')

  for (const value of Object.values(moduleExports)) {
    if (!value || typeof value !== 'object') continue

    if (
      'getEncryptConfig' in value &&
      typeof (value as { getEncryptConfig?: unknown }).getEncryptConfig ===
        'function'
    ) {
      client = value as EncryptionClient
      continue
    }

    if (
      'tableName' in value &&
      typeof (value as { tableName?: unknown }).tableName === 'string' &&
      'build' in value &&
      typeof (value as { build?: unknown }).build === 'function'
    ) {
      const table = value as EncryptedTableLike
      tables.set(table.tableName, table)
      continue
    }

    // Drizzle pgTable — Symbol.for('drizzle:Name') is set by drizzle-orm
    // on anything constructed via `pgTable()`. We'll run extractEncryptionSchema
    // on these in a second pass.
    if ((value as Record<symbol, unknown>)[DRIZZLE_NAME_SYMBOL] !== undefined) {
      drizzleCandidates.push(value)
    }
  }

  // Second pass: auto-derive EncryptedTable schemas from drizzle pgTable
  // exports so users don't have to manually export the result of
  // extractEncryptionSchema(). Silently no-op if @cipherstash/stack-drizzle
  // isn't installed (e.g. a Supabase-only project).
  if (drizzleCandidates.length > 0) {
    try {
      const drizzleModule = (await import('@cipherstash/stack-drizzle')) as {
        extractEncryptionSchema?: (t: unknown) => EncryptedTableLike
      }
      const extract = drizzleModule.extractEncryptionSchema
      if (extract) {
        for (const candidate of drizzleCandidates) {
          try {
            const derived = extract(candidate)
            if (derived?.tableName && !tables.has(derived.tableName)) {
              tables.set(derived.tableName, derived)
            }
          } catch {
            // Table has no encrypted columns, or extraction failed for
            // another reason. Ignore — not every drizzle table is a
            // backfill target.
          }
        }
      }
    } catch {
      // @cipherstash/stack-drizzle not installed; skip drizzle fallback.
    }
  }

  if (!client) {
    console.error(
      `Error: No EncryptionClient export found in ${stashConfig.client}.`,
    )
    process.exit(1)
  }

  // The same refusal `stash eql validate` gets from
  // `loadEncryptConfig`, applied here because `stash encrypt` does not go
  // through that loader. Called, not re-implemented: it guards one file, so the
  // two commands must say one thing about it. Without this, `requireTable`
  // reported `Table "users" was not found … Available: __stash_placeholder__`,
  // naming the symptom and not the cause (#787 review).
  requireUsableEncryptConfig(client.getEncryptConfig(), stashConfig.client)

  return { stashConfig, client, tables }
}

/**
 * The usual locations of a contract emitted by Prisma 8, relative to the
 * project root. `prisma contract emit` writes `contract.json` next to the
 * authored contract. The scaffolds place the authored contract under
 * `src/prisma/` or `prisma/`.
 */
const PRISMA_NEXT_CONTRACT_CANDIDATES = [
  'src/prisma/contract.json',
  'prisma/contract.json',
  'contract.json',
]

/**
 * Derive an `EncryptionContext` for a Prisma project: Prisma 8, or the Prisma
 * Next preview. `loadEncryptionContext` uses this fallback when the configured
 * encrypt client file does not exist.
 *
 * A Prisma integration has no client file, by design. The Prisma Schema
 * Language (PSL) contract declares the encrypted columns. The runtime adapter
 * derives the v3 schemas from the emitted `contract.json` with
 * `deriveStackSchemasV3`, then constructs the same `Encryption` client that
 * this function builds. Using the same derivation gives the CLI the same
 * schema as the application.
 *
 * Returns `undefined` when the project uses neither, so the caller can
 * report its existing missing-client error. In a detected Prisma project, a
 * failure is a hard error (exit 1) that names the missing piece.
 * A "client file not found" error there would point users at a file they are
 * not supposed to write.
 *
 * `@cipherstash/stack-prisma` and `@cipherstash/stack` are both resolved from
 * the user's project, by jiti anchored at their `package.json`. Neither is
 * resolved from the CLI's own dependency tree, so the derived schemas and the
 * client always match the versions the application runs.
 */
async function tryLoadPrismaNextContext(
  stashConfig: ResolvedStashConfig,
): Promise<EncryptionContext | undefined> {
  const cwd = process.cwd()
  const prismaKind = detectPrismaProject(cwd)
  if (prismaKind === false) return undefined
  // A project still on the Prisma Next preview has the `prisma-next` command,
  // not `prisma`. Name the command that the project has installed.
  const prismaName = prismaKind === 'preview' ? 'Prisma Next' : 'Prisma 8'
  const emitCommand =
    prismaKind === 'preview'
      ? '`prisma-next contract emit`'
      : '`prisma contract emit`'

  const contractPath = PRISMA_NEXT_CONTRACT_CANDIDATES.map((candidate) =>
    path.resolve(cwd, candidate),
  ).find((candidate) => fs.existsSync(candidate))
  if (!contractPath) {
    console.error(
      `Error: This looks like a ${prismaName} project, but no emitted contract was found.\n` +
        `Searched: ${PRISMA_NEXT_CONTRACT_CANDIDATES.join(', ')}\n\n` +
        `Run ${emitCommand} first. (Or point "client" in stash.config.ts at an encryption client file to skip contract derivation.)`,
    )
    process.exit(1)
  }

  const { createJiti } = await import('jiti')
  const jiti = createJiti(path.join(cwd, 'package.json'), {
    interopDefault: true,
  })

  let deriveStackSchemasV3: (contract: unknown) => readonly unknown[]
  let Encryption: (opts: {
    schemas: readonly unknown[]
  }) => Promise<EncryptionClient>
  try {
    const stackPrismaV3 = (await jiti.import(
      '@cipherstash/stack-prisma/v3',
    )) as {
      deriveStackSchemasV3: typeof deriveStackSchemasV3
    }
    deriveStackSchemasV3 = stackPrismaV3.deriveStackSchemasV3
    const stackV3 = (await jiti.import('@cipherstash/stack/v3')) as {
      Encryption: typeof Encryption
    }
    Encryption = stackV3.Encryption
  } catch (error) {
    console.error(
      'Error: Failed to load @cipherstash/stack-prisma / @cipherstash/stack from this project.\n' +
        `Both must be installed to run encrypt commands against a ${prismaName} contract.\n`,
    )
    console.error(error)
    process.exit(1)
  }

  let schemas: readonly unknown[]
  try {
    const contractJson = JSON.parse(
      fs.readFileSync(contractPath, 'utf-8'),
    ) as unknown
    schemas = deriveStackSchemasV3(contractJson)
  } catch (error) {
    // deriveStackSchemasV3's own errors are author-facing and name the
    // offending column; JSON.parse errors name the broken file below.
    console.error(
      `Error: Failed to derive encryption schemas from ${contractPath}\n`,
    )
    console.error(error)
    process.exit(1)
  }

  // `deriveStackSchemasV3` is typed from a jiti import, so its return value is
  // an assertion, not a checked fact. A version skew that renamed or reshaped
  // the export would hand us `undefined` here, and the `.length` read below
  // would throw a raw TypeError past all of this guidance (#819 review).
  if (!Array.isArray(schemas)) {
    console.error(
      `Error: @cipherstash/stack-prisma's deriveStackSchemasV3 returned ${typeof schemas}, not an array of tables.\n\n` +
        "This usually means the installed @cipherstash/stack-prisma doesn't match this CLI release. Align the versions and re-run.",
    )
    process.exit(1)
  }

  if (schemas.length === 0) {
    console.error(
      `Error: No cipherstash-encrypted columns found in ${contractPath}.\n\n` +
        `Declare at least one \`cipherstash.*()\` column in your contract and re-run ${emitCommand}.`,
    )
    process.exit(1)
  }

  // `Encryption()` throws on invalid credentials or config — a very plausible
  // first run. `loadEncryptionContext` is called before `backfillCommand`'s own
  // try/catch, so an unguarded throw here escapes as a raw stack trace, unlike
  // every other failure in this function. The client-file path doesn't have
  // this hole: there the client is constructed inside the user's module, which
  // `jiti.import` already wraps (#819 review).
  let client: EncryptionClient
  try {
    client = await Encryption({ schemas })
  } catch (error) {
    console.error(
      `Error: Failed to initialize the encryption client from ${contractPath}\n\n` +
        'Encryption schemas derived fine, so this is a credentials or keyset problem, not a contract one. Check CS_* in this shell (`stash env`) or your `~/.cipherstash` profile.\n',
    )
    console.error(error)
    process.exit(1)
  }

  requireUsableEncryptConfig(
    client.getEncryptConfig(),
    contractPath,
    `Encryption schemas derived from ${contractPath}`,
  )

  const tables = new Map<string, EncryptedTableLike>()
  for (const schema of schemas as EncryptedTableLike[]) {
    tables.set(schema.tableName, schema)
  }

  return { stashConfig, client, tables }
}

/**
 * Look up the `EncryptedTable` for the given table name in the loaded
 * context. Exits the process with code `1` if the table is not declared
 * in the user's encryption client file — without this schema, backfill
 * cannot call `bulkEncryptModels`.
 *
 * Accepts schema-qualified inputs (`public.users`) and falls back to the
 * unqualified name when no exact match is found — `EncryptedTable.tableName`
 * is typically declared without a schema, so `public.users` should still
 * resolve to a table whose `tableName === 'users'`.
 */
export function requireTable(
  ctx: EncryptionContext,
  tableName: string,
): EncryptedTableLike {
  const direct = ctx.tables.get(tableName)
  if (direct) return direct

  const dot = tableName.lastIndexOf('.')
  if (dot >= 0) {
    const unqualified = tableName.slice(dot + 1)
    const fallback = ctx.tables.get(unqualified)
    if (fallback) return fallback
  }

  const available = Array.from(ctx.tables.keys()).join(', ') || '(none)'
  console.error(
    `Error: Table "${tableName}" was not found in the encryption client exports.\n` +
      `Available: ${available}`,
  )
  process.exit(1)
}
