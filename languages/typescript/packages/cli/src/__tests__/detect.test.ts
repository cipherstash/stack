import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  detectDrizzle,
  detectPrismaNext,
  detectPrismaProject,
  detectSupabase,
  stripCommentsAndStrings,
} from '../commands/db/detect.js'

describe('detectSupabase', () => {
  it.each([
    ['postgres://user:pass@db.abc.supabase.co:5432/postgres', true],
    ['postgres://user:pass@db.abc.supabase.com:5432/postgres', true],
    [
      'postgres://user:pass@aws-0-us-east-1.pooler.supabase.com:6543/postgres',
      true,
    ],
    ['postgres://user:pass@localhost:5432/postgres', false],
    ['postgres://user:pass@db.neon.tech:5432/neondb', false],
    ['postgres://user:pass@ondemand.aws.neon.tech/neondb', false],
  ])('returns %s for %s', (url, expected) => {
    expect(detectSupabase(url)).toBe(expected)
  })

  it('returns false on undefined or malformed URLs', () => {
    expect(detectSupabase(undefined)).toBe(false)
    expect(detectSupabase('not a url')).toBe(false)
    expect(detectSupabase('')).toBe(false)
  })
})

describe('detectDrizzle', () => {
  let tmpDir: string

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stash-detect-drizzle-'))
  })

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('returns true when a drizzle.config.ts exists', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'drizzle.config.ts'),
      'export default {}',
    )
    expect(detectDrizzle(tmpDir)).toBe(true)
  })

  it('returns true for drizzle.config.js', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'drizzle.config.js'),
      'module.exports = {}',
    )
    expect(detectDrizzle(tmpDir)).toBe(true)
  })

  it('returns true when package.json lists drizzle-orm', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ dependencies: { 'drizzle-orm': '^0.40.0' } }),
    )
    expect(detectDrizzle(tmpDir)).toBe(true)
  })

  it('returns true when package.json lists drizzle-kit as devDep', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ devDependencies: { 'drizzle-kit': '^0.30.0' } }),
    )
    expect(detectDrizzle(tmpDir)).toBe(true)
  })

  it('returns false when nothing indicates drizzle', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ dependencies: { prisma: '^5.0.0' } }),
    )
    expect(detectDrizzle(tmpDir)).toBe(false)
  })

  it('returns false on an empty directory', () => {
    expect(detectDrizzle(tmpDir)).toBe(false)
  })

  it('tolerates an unreadable package.json', () => {
    fs.writeFileSync(path.join(tmpDir, 'package.json'), '{ not valid json')
    expect(detectDrizzle(tmpDir)).toBe(false)
  })
})

describe('stripCommentsAndStrings', () => {
  it('drops line and block comments and keeps the code around them', () => {
    expect(stripCommentsAndStrings('a // gone\nb /* gone\n too */ c')).toBe(
      'a \nb   c',
    )
  })

  it('empties string literals of every kind', () => {
    expect(stripCommentsAndStrings('x = \'one\' + "two" + `three`')).toBe(
      'x = \'\' + "" + ``',
    )
  })

  it('does not take `//` inside a string for a comment', () => {
    // Otherwise a URL would hide the rest of its line.
    expect(
      stripCommentsAndStrings(
        "from('https://example.com'); definePrismaConfig()",
      ),
    ).toBe("from(''); definePrismaConfig()")
  })

  it('steps over an escaped quote', () => {
    expect(stripCommentsAndStrings("'it\\'s' + after")).toBe("'' + after")
  })

  it('stops at the end of an unterminated comment or string', () => {
    expect(stripCommentsAndStrings('a /* never closed')).toBe('a  ')
    expect(stripCommentsAndStrings("a 'never closed")).toBe("a ''")
  })
})

describe('detectPrismaProject', () => {
  let dir: string
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detect-prisma-'))
  })
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  const write = (name: string, body: string) =>
    fs.writeFileSync(path.join(dir, name), body)
  const deps = (dependencies: Record<string, string>) =>
    write('package.json', JSON.stringify({ dependencies }))

  it('is false for an empty directory', () => {
    expect(detectPrismaProject(dir)).toBe(false)
    expect(detectPrismaNext(dir)).toBe(false)
  })

  it.each([
    ['an import', "import { definePrismaConfig } from 'prisma/config'\n"],
    ['a call', 'export default definePrismaConfig({})\n'],
  ])(
    'reads a prisma.config.ts with %s of the helper as Prisma 8',
    (_what, body) => {
      write('prisma.config.ts', body)
      expect(detectPrismaProject(dir)).toBe('prisma8')
      expect(detectPrismaNext(dir)).toBe(true)
    },
  )

  it('does not read a prisma.config.ts that only mentions the helper', () => {
    write(
      'prisma.config.ts',
      "// Prisma 8 uses definePrismaConfig\nimport { defineConfig } from 'prisma/config'\nexport default defineConfig({})\n",
    )
    expect(detectPrismaProject(dir)).toBe(false)
  })

  it('reads a prisma-next.config.* as the preview', () => {
    write('prisma-next.config.mjs', 'export default {}')
    expect(detectPrismaProject(dir)).toBe('preview')
    expect(detectPrismaNext(dir)).toBe(true)
  })

  it('reads a Prisma 8 config as Prisma 8 even with preview leftovers', () => {
    write('prisma-next.config.ts', 'export default {}')
    write('prisma.config.ts', 'export default definePrismaConfig({})')
    deps({ 'prisma-next': '0.17.0' })
    expect(detectPrismaProject(dir)).toBe('prisma8')
  })

  it.each([
    [{ 'prisma-next': '0.17.0' }, 'preview'],
    [{ '@prisma-next/cli': '0.16.0' }, 'preview'],
    [{ '@prisma/orm-postgres': '0.17.0' }, 'preview'],
    [{ '@prisma/orm-postgres': '~0.17.0' }, 'preview'],
    [{ '@prisma/orm-postgres': '8.0.0' }, 'prisma8'],
    [{ '@prisma/orm-postgres': '^8.0.0-rc.29' }, 'prisma8'],
    [{ '@prisma/orm-postgres': '10.0.1' }, 'prisma8'],
    [{ '@prisma/orm-postgres': 'workspace:*' }, 'prisma8'],
    [{ '@cipherstash/stack-prisma': '1.2.1' }, 'prisma8'],
    [{ '@prisma/client': '7.10.1', prisma: '7.10.1' }, false],
  ] as const)('reads dependencies %j as %s', (dependencies, kind) => {
    deps(dependencies)
    expect(detectPrismaProject(dir)).toBe(kind)
  })

  it('is false when package.json does not parse', () => {
    write('package.json', '{ not json')
    expect(detectPrismaProject(dir)).toBe(false)
  })
})
