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

  it('still recognises a project on the preview release (prisma-next.config.ts)', () => {
    writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}')

    expect(prismaNextInstallGuard(dir, {})).toContain(
      messages.eql.prismaNextDetected,
    )
  })

  it('blocks when a Prisma 8 ORM package is a dependency', () => {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ dependencies: { '@prisma/orm-postgres': '8.0.0' } }),
    )

    expect(prismaNextInstallGuard(dir, {})).not.toBeNull()
  })
})
