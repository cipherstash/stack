import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { messages } from '../../../../messages.js'
import { createPrismaProvider } from '../prisma.js'

describe('createPrismaProvider', () => {
  const provider = createPrismaProvider()

  it('reports the `prisma` referrer name (consistent with --supabase/--drizzle)', () => {
    // The flag is `--prisma`. `provider.name` is what init records as the
    // referrer. `build-schema` and `install-eql` do not read the name. They
    // read `provider.selected` to choose the Prisma 8 integration.
    expect(provider.name).toBe('prisma')
  })

  it('leads with the upgrade for a project still on Prisma Next', () => {
    // None of the Prisma 8 commands below exist on the preview.
    const dir = mkdtempSync(join(tmpdir(), 'prisma-provider-'))
    writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}')
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(dir)
    try {
      const steps = provider.getNextSteps({}, 'pnpm')
      expect(steps[0]).toContain('Upgrade to Prisma 8 first')
      expect(steps[0]).toContain(messages.eql.prismaPreviewUpgrade)
    } finally {
      cwd.mockRestore()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('adds no upgrade step for a Prisma 8 project', () => {
    const dir = mkdtempSync(join(tmpdir(), 'prisma-provider-'))
    writeFileSync(
      join(dir, 'prisma.config.ts'),
      "import { definePrismaConfig } from 'prisma/config'\nexport default definePrismaConfig({})\n",
    )
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(dir)
    try {
      const steps = provider.getNextSteps({}, 'pnpm')
      expect(steps.join('\n')).not.toContain('Upgrade to Prisma 8 first')
    } finally {
      cwd.mockRestore()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('points at prisma migration plan + apply rather than stash eql install', () => {
    const steps = provider.getNextSteps({}, 'pnpm')
    // The Prisma guidance depends on this check. Prisma 8 users never run
    // `stash eql install`, because the framework handles the EQL bundle.
    for (const step of steps) {
      expect(step).not.toMatch(/stash eql install/)
    }
    const planApply = steps.find((s) => s.includes('migration plan'))
    expect(planApply).toBeDefined()
    expect(planApply).toContain('prisma db migrate')
  })

  // A downloaded `prisma` has its own copy of the ORM packages. The CLI
  // refuses to run beside the project's copy (`CLI.SECOND_PACKAGE_COPY`).
  it.each([
    ['npm', 'npx --no-install prisma'],
    ['pnpm', 'pnpm exec prisma'],
    ['yarn', 'yarn prisma'],
    ['bun', 'bun x --no-install prisma'],
  ] as const)("runs the project's own prisma under %s", (pm, command) => {
    const steps = provider.getNextSteps({}, pm)
    expect(steps.some((s) => s.includes(`${command} contract emit`))).toBe(true)
    expect(
      steps.some((s) =>
        s.includes(`${command} migration plan && ${command} db migrate`),
      ),
    ).toBe(true)
    for (const step of steps) {
      expect(step).not.toMatch(/(dlx|bunx) prisma\b/)
    }
  })

  it('names the config key Prisma 8 reads', () => {
    const steps = provider.getNextSteps({}, 'npm')
    expect(
      steps.some((s) => s.includes('`extensions` in prisma.config.ts')),
    ).toBe(true)
    for (const step of steps) expect(step).not.toContain('extensionPacks')
  })

  it('mentions cipherstashFromStack rather than a hand-written encryption client', () => {
    const steps = provider.getNextSteps({}, 'pnpm')
    expect(steps.some((s) => s.includes('cipherstashFromStack'))).toBe(true)
    for (const step of steps) {
      expect(step).not.toMatch(/encryption\/index\.ts/)
    }
  })
})
