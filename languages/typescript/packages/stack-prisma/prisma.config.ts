/**
 * Prisma config for the `@cipherstash/stack-prisma` package itself.
 *
 * The CLI treats the extension package as a self-contained project:
 *
 *   - `prisma contract emit` writes `src/contract.{json,d.ts}`, beside the
 *     `src/contract.prisma` source.
 *   - The migration self-emit script
 *     (`pnpm tsx migrations/<dirName>/migration.ts`) writes
 *     `migrations/<dirName>/{ops,migration}.json`. The script's input is
 *     the hand-edited `migration.ts` subclass of a new migration. Never
 *     re-emit a migration that has been published.
 *
 * Only maintainers need this config. Application authors who consume this
 * package do not. An application's own `prisma.config.ts` registers the
 * extension with `extensions: [cipherstash]`. The descriptor at
 * `src/exports/control.ts` JSON-imports the on-disk artefacts emitted here.
 */

import { definePrismaConfig } from '@prisma/cli-engine'
import { prismaContract } from '@prisma/orm-family-sql/contract-psl/provider'
import sql from '@prisma/orm-family-sql/family/control'
import { postgres15, postgresDriver } from '@prisma/orm-postgres/config'
import postgresAdapter from '@prisma/orm-target-postgres/adapter/control'
import postgres from '@prisma/orm-target-postgres/target/control'
import { postgresCreateNamespace } from '@prisma/orm-target-postgres/target/types'
import { defineConfig as ormConfig } from '@prisma/orm-toolchain/cli/config-types'

export default definePrismaConfig({
  orm: ormConfig({
    family: sql,
    target: postgres,
    adapter: postgresAdapter,
    contract: {
      ...prismaContract('./src/contract.prisma', {
        output: 'src/contract.json',
        target: postgres,
        createNamespace: postgresCreateNamespace,
        // What the oldest Postgres this extension supports provides. An app's
        // contract must require at least this much.
        requiredCapabilities: [...postgres15, ...postgresDriver],
      }),
      // The module generated `contract.d.ts` files import their types from.
      // Private to this package (`imports` in package.json): a relative path
      // is refused, because the copy kept beside each migration is written
      // into another folder.
      typesModule: '#contract-types',
    },
    migrations: {
      dir: 'migrations',
      module: '@prisma/orm-target-postgres/target/migration',
    },
  }),
})
