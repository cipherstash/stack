import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { messages } from '../../src/messages.js'
import { runPiped } from '../helpers/spawn-piped.js'

/**
 * `stash eql install` must refuse in a Prisma 8 project (Prisma 8 owns
 * EQL installation via its own migration ledger). The guard fires before any
 * database I/O, so this needs no DB — and proves the wiring end-to-end (the
 * pure guard is unit-tested separately).
 */
describe('stash eql install — Prisma 8 guard', () => {
  let dir: string
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'eql-install-pn-e2e-'))
  })
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('refuses with actionable guidance and exits 1 (no DB needed)', async () => {
    writeFileSync(
      join(dir, 'prisma.config.ts'),
      "import { definePrismaConfig } from 'prisma/config'\nexport default definePrismaConfig({})\n",
    )

    const r = await runPiped(['eql', 'install'], { cwd: dir, timeoutMs: 15000 })

    expect(r.timedOut).toBe(false)
    expect(r.exitCode).toBe(1)
    const out = r.stdout + r.stderr
    expect(out).toContain(messages.eql.prismaNextDetected)
    expect(out).toContain('prisma db migrate')
    expect(out).toContain('--force')
  })

  it('names the preview command and the upgrade for a project still on Prisma Next', async () => {
    writeFileSync(join(dir, 'prisma-next.config.ts'), 'export default {}\n')

    const r = await runPiped(['eql', 'install'], { cwd: dir, timeoutMs: 15000 })

    expect(r.timedOut).toBe(false)
    expect(r.exitCode).toBe(1)
    const out = r.stdout + r.stderr
    expect(out).toContain(messages.eql.prismaPreviewDetected)
    expect(out).toContain('prisma-next migrate')
    expect(out).toContain('Upgrading from Prisma Next 0.17')
    expect(out).not.toContain('prisma db migrate')
  })
})
