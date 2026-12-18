/**
 * Prisma config for the `@cipherstash/stack-prisma` package itself.
 *
 * The extension package is treated as a self-contained "project" for
 * the CLI: `prisma contract emit` writes `src/contract.{json,d.ts}`
 * (colocated with the `src/contract.prisma` source); the migration
 * self-emit script (`pnpm tsx migrations/<dirName>/migration.ts`) writes
 * `migrations/<dirName>/{ops,migration}.json` from the hand-edited
 * `migration.ts` subclass of a NEW migration. Never re-emit one that has
 * been published.
 *
 * This config is **maintainer-only** — application authors who consume
 * this package do not need it. Their own `prisma.config.ts` registers the
 * extension via `extensions: [cipherstash]`; the descriptor at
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
