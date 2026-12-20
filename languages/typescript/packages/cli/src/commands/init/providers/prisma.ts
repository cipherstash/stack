import { messages } from '../../../messages.js'
import { detectPrismaProject } from '../../db/detect.js'
import type { InitProvider } from '../types.js'
import { execCommand, type PackageManager, runnerCommand } from '../utils.js'

/**
 * The `--prisma` provider, for the Prisma 8 framework. Prisma 8 is the only
 * Prisma integration that Stack provides, so `provider.name` is the short
 * `'prisma'`. Referrer tracking uses that name, and the name matches
 * `--supabase` and `--drizzle`.
 *
 * The internal `Integration` value that the provider resolves to stays
 * `'prisma-next'` (see `build-schema.ts`). The code that selects skills,
 * dependencies, and prompts therefore stays on the existing Prisma 8 path.
 */
export function createPrismaProvider(): InitProvider {
  return {
    name: 'prisma',
    selected: ['prisma'],
    introMessage: 'Setting up CipherStash for your Prisma 8 project...',
    // Prisma 8's migration framework replaces the EQL bundle install and the
    // schema scaffold steps. The next-steps list below therefore names
    // `prisma migration plan` and `prisma db migrate` instead of
    // `stash eql install`. The list also names `cipherstashFromStack` instead
    // of an `encryption/index.ts` placeholder.
    getNextSteps(_state, pm: PackageManager): string[] {
      const stash = runnerCommand(pm, 'stash')
      // Run the project's own `prisma`, never a one-off download. The CLI
      // refuses to run when its copy of the ORM packages is not the project's
      // copy (`CLI.SECOND_PACKAGE_COPY`). A `pnpm dlx` download never has the
      // project's copy.
      const prisma = `${execCommand(pm)} prisma`
      // A project still on the Prisma Next preview has none of the commands
      // below. Put the upgrade first, because every other step depends on it.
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
