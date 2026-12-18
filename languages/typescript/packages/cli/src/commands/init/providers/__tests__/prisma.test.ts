import { describe, expect, it } from 'vitest'
import { createPrismaProvider } from '../prisma.js'

describe('createPrismaProvider', () => {
  const provider = createPrismaProvider()

  it('reports the `prisma` referrer name (consistent with --supabase/--drizzle)', () => {
    // The flag is `--prisma`; `provider.name` is what init records as the
    // referrer and what build-schema/install-eql branch on to force the
    // Prisma 8 integration.
    expect(provider.name).toBe('prisma')
  })

  it('points at prisma migration plan + apply rather than stash eql install', () => {
    const steps = provider.getNextSteps({}, 'pnpm')
    // The whole story hinges on this: Prisma 8 users never run
    // `stash eql install` — the framework handles the EQL bundle.
    for (const step of steps) {
      expect(step).not.toMatch(/stash eql install/)
    }
    const planApply = steps.find((s) => s.includes('migration plan'))
    expect(planApply).toBeDefined()
    expect(planApply).toContain('prisma db migrate')
  })

  // A downloaded `prisma` carries its own copy of the ORM packages, and the
  // CLI refuses to run beside the project's (`CLI.SECOND_PACKAGE_COPY`).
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
