import 'dotenv/config'
import cipherstash from '@cipherstash/stack-prisma/control'
import {
  defineConfig as ormConfig,
  postgres15,
  postgresDriver,
} from '@prisma/orm-postgres/config'
import { definePrismaConfig } from 'prisma/config'

const databaseUrl = process.env['DATABASE_URL']

export default definePrismaConfig({
  // An application depends on exactly one database package, here
  // `@prisma/orm-postgres`. The package's `defineConfig` sets up the
  // family, target, adapter, driver, and Prisma schema language (PSL)
  // provider.
  orm: ormConfig({
    contract: {
      path: './prisma/schema.prisma',
      // What the app needs from the database it runs on. `postgres15` is
      // the oldest PostgreSQL the extension supports. If every database
      // you deploy to is newer, name a newer list, up to `postgres18`.
      requiredCapabilities: [...postgres15, ...postgresDriver],
    },
    output: 'src/prisma',
    extensions: [cipherstash],
    migrations: {
      dir: 'migrations',
    },
    // `contract emit` does not need a database connection. Only
    // `prisma db migrate` does. The config passes `connection` when
    // `DATABASE_URL` is set, so the same config supports every CLI
    // subcommand. If the connection is missing, `prisma db migrate`
    // reports the error itself.
    ...(databaseUrl ? { db: { connection: databaseUrl } } : {}),
  }),
})
