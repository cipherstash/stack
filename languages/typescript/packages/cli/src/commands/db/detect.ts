import { existsSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, resolve } from 'node:path'

/**
 * Return true when the connection string points at a Supabase-hosted Postgres.
 *
 * Supabase routes production connections through `*.supabase.co`,
 * `*.supabase.com`, and the pgBouncer pooler at `*.pooler.supabase.com`.
 * Matching on host means we auto-detect regardless of direct vs pooled
 * connection string.
 */
export function detectSupabase(databaseUrl: string | undefined): boolean {
  if (!databaseUrl) return false

  let host: string
  try {
    host = new URL(databaseUrl).hostname
  } catch {
    return false
  }

  return (
    host.endsWith('.supabase.co') ||
    host.endsWith('.supabase.com') ||
    host.endsWith('.pooler.supabase.com')
  )
}

/**
 * Information about the Supabase project layout in the current working
 * directory. Pure filesystem facts — no DB calls and no I/O beyond `existsSync`
 * / `statSync`.
 */
export interface SupabaseProjectInfo {
  /**
   * Whether the migrations directory exists AND is a directory. Together with
   * {@link hasConfigToml} this is what `stash init --supabase` reads to decide
   * whether the project has somewhere local to write an install migration —
   * a hosted Supabase project with no CLI scaffolding does not, and falls back
   * to a direct `eql install`.
   */
  hasMigrationsDir: boolean
  /**
   * Whether `supabase/config.toml` exists. The stronger of the two signals: a
   * project that has run `supabase init` but never written a migration has the
   * config and no migrations directory. Also gates the `supabase status`
   * fallback in the database-URL resolver.
   */
  hasConfigToml: boolean
  /**
   * Absolute path to the migrations directory to write into. Defaults to
   * `<cwd>/supabase/migrations`, or `override` (resolved against `cwd` when
   * relative) when supplied via `eql migration --supabase --out`.
   */
  migrationsDir: string
}

/**
 * Inspect the working directory for Supabase CLI scaffolding.
 *
 * IMPORTANT: this is a hint — it does NOT enable `--supabase`. The user must
 * pass `--supabase` explicitly for the migration-file flow to activate
 * (`stash init --supabase` counts as that explicit choice).
 *
 * `migrationsDir` is returned whether or not it exists, because it is also the
 * path `eql migration --supabase` creates.
 *
 * @param cwd - Project root to inspect.
 * @param override - Optional `--out` override. Absolute paths are used as-is;
 *   relative paths are resolved against `cwd`.
 */
export function detectSupabaseProject(
  cwd: string,
  override?: string,
): SupabaseProjectInfo {
  const migrationsDir = override
    ? isAbsolute(override)
      ? override
      : resolve(cwd, override)
    : resolve(cwd, 'supabase', 'migrations')

  const hasMigrationsDir = existsAsDirectory(migrationsDir)
  const hasConfigToml = existsSync(resolve(cwd, 'supabase', 'config.toml'))

  return { hasMigrationsDir, hasConfigToml, migrationsDir }
}

function existsAsDirectory(path: string): boolean {
  if (!existsSync(path)) return false
  try {
    return statSync(path).isDirectory()
  } catch {
    return false
  }
}

/**
 * Return true when the project uses Drizzle.
 *
 * We look for a `drizzle.config.*` file at the cwd (fast path) or
 * `drizzle-orm` / `drizzle-kit` listed in the project's package.json.
 * Either signal alone is enough — Drizzle users always have at least one.
 */
export function detectDrizzle(cwd: string): boolean {
  const configCandidates = [
    'drizzle.config.ts',
    'drizzle.config.js',
    'drizzle.config.mjs',
    'drizzle.config.cjs',
  ]
  for (const candidate of configCandidates) {
    if (existsSync(resolve(cwd, candidate))) return true
  }

  const pkgPath = resolve(cwd, 'package.json')
  if (!existsSync(pkgPath)) return false

  try {
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8')) as {
      dependencies?: Record<string, unknown>
      devDependencies?: Record<string, unknown>
      peerDependencies?: Record<string, unknown>
      optionalDependencies?: Record<string, unknown>
    }
    const deps = {
      ...pkg.dependencies,
      ...pkg.devDependencies,
      ...pkg.peerDependencies,
      ...pkg.optionalDependencies,
    }
    return 'drizzle-orm' in deps || 'drizzle-kit' in deps
  } catch {
    return false
  }
}

/**
 * Which Prisma the project uses. This CLI distinguishes two:
 *
 *   - `'prisma8'`: Prisma 8.
 *   - `'preview'`: Prisma Next, the preview that came before Prisma 8 (0.17
 *     and earlier). Prisma Next has a `prisma-next` command and none of the
 *     Prisma 8 commands. A caller must not print `prisma db migrate` or
 *     `prisma contract emit` for a preview project.
 */
export type PrismaProjectKind = 'prisma8' | 'preview'

const PRISMA_CONFIG_EXTENSIONS = ['ts', 'js', 'mjs', 'cjs', 'mts', 'cts']

/**
 * Say which Prisma the project uses, or `false` for neither.
 *
 * A `prisma.config.*` at the cwd that imports or calls `definePrismaConfig`
 * means Prisma 8. The file name alone does not: Prisma 7 also reads a
 * `prisma.config.ts`. A Prisma 7 project has none of the migration tools that
 * the Prisma 8 path needs. `definePrismaConfig` in a comment or a string does
 * not count either, so the search skips comments and strings.
 *
 * Without that file, any sign of a preview install means a preview project.
 * The signs are a `prisma-next.config.*`, a dependency on `prisma-next` or
 * on `@prisma-next/cli`, or an `@prisma/orm-*` package pinned to a 0.x
 * version. The 0.17 preview was already published under `@prisma/orm-*`.
 *
 * Otherwise, a dependency on an `@prisma/orm-*` package or on
 * `@cipherstash/stack-prisma` is read as Prisma 8.
 */
export function detectPrismaProject(cwd: string): PrismaProjectKind | false {
  let previewConfig = false
  for (const extension of PRISMA_CONFIG_EXTENSIONS) {
    if (definesPrisma8Config(resolve(cwd, `prisma.config.${extension}`))) {
      return 'prisma8'
    }
    if (existsSync(resolve(cwd, `prisma-next.config.${extension}`))) {
      previewConfig = true
    }
  }
  if (previewConfig) return 'preview'

  const pkgPath = resolve(cwd, 'package.json')
  if (!existsSync(pkgPath)) return false

  try {
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8')) as {
      dependencies?: Record<string, unknown>
      devDependencies?: Record<string, unknown>
      peerDependencies?: Record<string, unknown>
      optionalDependencies?: Record<string, unknown>
    }
    const deps: Record<string, unknown> = {
      ...pkg.dependencies,
      ...pkg.devDependencies,
      ...pkg.peerDependencies,
      ...pkg.optionalDependencies,
    }
    const ormPackages = Object.keys(deps).filter((name) =>
      name.startsWith('@prisma/orm-'),
    )
    if (
      'prisma-next' in deps ||
      '@prisma-next/cli' in deps ||
      ormPackages.some((name) => isZeroMajorRange(deps[name]))
    ) {
      return 'preview'
    }
    if (ormPackages.length > 0 || '@cipherstash/stack-prisma' in deps) {
      return 'prisma8'
    }
    return false
  } catch {
    return false
  }
}

/**
 * Return true when the project uses Prisma 8 or the Prisma Next preview.
 * Callers that print a command must ask {@link detectPrismaProject} which.
 */
export function detectPrismaNext(cwd: string): boolean {
  return detectPrismaProject(cwd) !== false
}

/**
 * True for a version range whose first number is 0, such as `0.17.0` or
 * `^0.17.0`. A range with no number in it, such as `workspace:*` or
 * `catalog:`, gives no version, so the result is false.
 */
function isZeroMajorRange(range: unknown): boolean {
  if (typeof range !== 'string') return false
  return /^\D*0\./.test(range.replace(/^(npm|workspace):/, ''))
}

function definesPrisma8Config(path: string): boolean {
  if (!existsSync(path)) return false
  try {
    return /\bdefinePrismaConfig\b/.test(
      stripCommentsAndStrings(readFileSync(path, 'utf-8')),
    )
  } catch {
    return false
  }
}

/**
 * Blank out comments and the contents of string literals. A search of what
 * is left then finds the identifiers the code uses, not the ones it mentions.
 *
 * The scanner is not a parser. A template literal counts as one string up to
 * its closing backtick. A regex literal is not recognised. Either can only
 * hide text from the search, never add any.
 */
export function stripCommentsAndStrings(source: string): string {
  let out = ''
  let i = 0
  while (i < source.length) {
    const char = source[i]
    const next = source[i + 1]
    if (char === '/' && next === '/') {
      const end = source.indexOf('\n', i)
      i = end === -1 ? source.length : end
    } else if (char === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2)
      i = end === -1 ? source.length : end + 2
      out += ' '
    } else if (char === '"' || char === "'" || char === '`') {
      i += 1
      while (i < source.length && source[i] !== char) {
        i += source[i] === '\\' ? 2 : 1
      }
      i += 1
      out += char + char
    } else {
      out += char
      i += 1
    }
  }
  return out
}
