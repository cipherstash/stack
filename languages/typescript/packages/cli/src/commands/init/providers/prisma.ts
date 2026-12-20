import { messages } from '../../../messages.js'
import { detectPrismaProject } from '../../db/detect.js'
import type { InitProvider } from '../types.js'
import { execCommand, type PackageManager, runnerCommand } from '../utils.js'

/**
 * The `--prisma` provider. It backs the Prisma 8 framework (the only
 * Prisma integration Stack ships), so `provider.name` is the short,
 * `--supabase`/`--drizzle`-consistent `'prisma'` used for referrer tracking,
 * while the internal `Integration` value it resolves to stays `'prisma-next'`
 * (see build-schema.ts) — that keeps skill/dependency/prompt wiring on the
 * existing Prisma 8 path.
 */
export function createPrismaProvider(): InitProvider {
  return {
    name: 'prisma',
    selected: ['prisma'],
    introMessage: 'Setting up CipherStash for your Prisma 8 project...',
    // Note: Prisma 8 absorbs the EQL bundle install and schema
    // scaffold steps via its migration framework. The next-steps list
    // below therefore points at `prisma migration plan` and `prisma db migrate`
    // instead of `stash eql install`, and at `cipherstashFromStack`
    // instead of an `encryption/index.ts` placeholder.
    getNextSteps(_state, pm: PackageManager): string[] {
      const stash = runnerCommand(pm, 'stash')
      // The project's own `prisma`, never a one-off download: the CLI refuses
      // to run when its copy of the ORM packages is not the project's
      // (`CLI.SECOND_PACKAGE_COPY`), which a `pnpm dlx` copy never is.
      const prisma = `${execCommand(pm)} prisma`
      // A project still on the Prisma Next preview has none of the commands
      // below. Lead with the upgrade, which the rest depends on.
      const upgradeFirst =
        detectPrismaProject(process.cwd()) === 'preview'
          ? [
              `Upgrade to Prisma 8 first: this project is still on Prisma Next. ${messages.eql.prismaPreviewUpgrade}`,
            ]
          : []
      return [
        ...upgradeFirst,
        'Declare encrypted columns in prisma/schema.prisma using cipherstash.TextSearch(), cipherstash.DateOrd(), …',
        'Register the extension: add `cipherstash` to `extensions` in prisma.config.ts',
        `Generate the contract: ${prisma} contract emit`,
        `Plan + apply (installs the EQL bundle alongside your app schema): ${prisma} migration plan && ${prisma} db migrate`,
        'Wire the runtime: cipherstashFromStack({ contractJson }) — see @cipherstash/stack-prisma/stack',
        `Customize your schema: ${stash} wizard (AI-guided, automated)`,
        'Prisma 8 guide: https://cipherstash.com/docs/stack/cipherstash/encryption/prisma-next',
        'Dashboard: https://dashboard.cipherstash.com/workspaces',
        'Need help? Discord or support@cipherstash.com',
      ]
    },
  }
}
