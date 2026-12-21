import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { messages } from '../../../messages.js'
import { prismaNextInstallGuard } from '../install.js'

const PRISMA_8_CONFIG = `import { definePrismaConfig } from 'prisma/config'
export default definePrismaConfig({})
`

describe('prismaNextInstallGuard', () => {
  let dir: string
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'pn-install-guard-'))
  })
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('blocks with actionable guidance when a prisma.config is present', () => {
    writeFileSync(join(dir, 'prisma.config.ts'), PRISMA_8_CONFIG)

    const msg = prismaNextInstallGuard(dir, {})
    expect(msg).not.toBeNull()
    expect(msg).toContain(messages.eql.prismaNextDetected)
    expect(msg).toContain('prisma db migrate')
    expect(msg).toContain('--force')
  })

  it('blocks when @cipherstash/stack-prisma is a dependency', () => {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({
        dependencies: { '@cipherstash/stack-prisma': '1.0.0' },
      }),
    )

    expect(prismaNextInstallGuard(dir, {})).toContain(
      messages.eql.prismaNextDetected,
    )
  })

  it('returns null (allows) with --force, even in a prisma-next project', () => {
    writeFileSync(join(dir, 'prisma.config.ts'), PRISMA_8_CONFIG)

    expect(prismaNextInstallGuard(dir, { force: true })).toBeNull()
  })

  it('returns null (allows) when the project is not Prisma 8', () => {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({
        dependencies: { '@cipherstash/stack-drizzle': '1.0.0' },
      }),
    )

    expect(prismaNextInstallGuard(dir, {})).toBeNull()
  })

  it('returns null (allows) for a Prisma 7 project, which has a prisma.config.ts of its own', () => {
    writeFileSync(
      join(dir, 'prisma.config.ts'),
      "import { defineConfig } from 'prisma/config'\nexport default defineConfig({ schema: 'prisma/schema.prisma' })\n",
    )
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({
        dependencies: { '@prisma/client': '7.10.1' },
        devDependencies: { prisma: '7.10.1' },
      }),
    )

    expect(prismaNextInstallGuard(dir, {})).toBeNull()
  })

  // A `defineConfig` file is Prisma 7's. Naming the Prisma 8 helper in a
  // comment or a string does not make it a Prisma 8 config.
  it.each([
    ['a line comment', '// Prisma 8 uses definePrismaConfig\n'],
    ['a block comment', '/* migrate to definePrismaConfig later */\n'],
    ['a string', "const note = 'definePrismaConfig'\n"],
  ])(
    'returns null (allows) when a Prisma 7 config names the helper only in %s',
    (_where, extra) => {
      writeFileSync(
        join(dir, 'prisma.config.ts'),
        `import { defineConfig } from 'prisma/config'\n${extra}export default defineConfig({ schema: 'prisma/schema.prisma' })\n`,
      )
      writeFileSync(
        join(dir, 'package.json'),
        JSON.stringify({ devDependencies: { prisma: '7.10.1' } }),
      )

      expect(prismaNextInstallGuard(dir, {})).toBeNull()
    },
  )

  it('still blocks when a comment sits beside a real Prisma 8 config', () => {
    writeFileSync(
      join(dir, 'prisma.config.ts'),
      `// see https://example.com/docs for definePrismaConfig\n${PRISMA_8_CONFIG}`,
    )

    expect(prismaNextInstallGuard(dir, {})).toContain('prisma db migrate')
  })

  describe('a project still on the Prisma Next preview', () => {
    // It has the `prisma-next` command and no `prisma` one, so the guard
    // names the command it has and says where the upgrade is.
    const expectPreviewGuidance = (msg: string | null) => {
      expect(msg).toContain(messages.eql.prismaPreviewDetected)
      expect(msg).toContain('`prisma-next migrate`')
      expect(msg).toContain(messages.eql.prismaPreviewUpgrade)
      expect(msg).toContain('--force')
      expect(msg).not.toContain(messages.eql.prismaNextDetected)
      expect(msg).not.toContain('prisma db migrate')
    }

    it('is recognised by its prisma-next.config.ts', () => {
      writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}')

      expectPreviewGuidance(prismaNextInstallGuard(dir, {}))
    })

    it.each([
      ['the prisma-next bin shim', { 'prisma-next': '0.17.0' }],
      ['the @prisma-next/cli scope', { '@prisma-next/cli': '0.16.0' }],
      ['an @prisma/orm-* package at 0.x', { '@prisma/orm-postgres': '0.17.0' }],
      [
        'an @prisma/orm-* package at ^0.x',
        { '@prisma/orm-postgres': '^0.17.0' },
      ],
    ])('is recognised by %s', (_signal, dependencies) => {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ dependencies }))

      expectPreviewGuidance(prismaNextInstallGuard(dir, {}))
    })

    it('is still allowed through with --force', () => {
      writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}')

      expect(prismaNextInstallGuard(dir, { force: true })).toBeNull()
    })

    it('counts as Prisma 8 once a Prisma 8 config sits beside the old one', () => {
      // Mid-upgrade: the old file is not deleted yet.
      writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}')
      writeFileSync(join(dir, 'prisma.config.ts'), PRISMA_8_CONFIG)

      const msg = prismaNextInstallGuard(dir, {})
      expect(msg).toContain(messages.eql.prismaNextDetected)
      expect(msg).toContain('prisma db migrate')
    })
  })

  it('blocks when a Prisma 8 ORM package is a dependency', () => {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ dependencies: { '@prisma/orm-postgres': '8.0.0' } }),
    )

    const msg = prismaNextInstallGuard(dir, {})
    expect(msg).toContain(messages.eql.prismaNextDetected)
    expect(msg).toContain('prisma db migrate')
  })

  it.each(['workspace:*', 'catalog:', '>=8.0.0-rc.28 <9'])(
    'reads an @prisma/orm-* range of %s as Prisma 8',
    (range) => {
      writeFileSync(
        join(dir, 'package.json'),
        JSON.stringify({ dependencies: { '@prisma/orm-postgres': range } }),
      )

      expect(prismaNextInstallGuard(dir, {})).toContain(
        messages.eql.prismaNextDetected,
      )
    },
  )
})
