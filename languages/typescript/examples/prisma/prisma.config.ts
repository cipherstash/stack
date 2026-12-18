import 'dotenv/config'
import cipherstash from '@cipherstash/stack-prisma/control'
import { defineConfig as ormConfig } from '@prisma/orm-postgres/config'
import { definePrismaConfig } from 'prisma/config'

const databaseUrl = process.env['DATABASE_URL']

export default definePrismaConfig({
  // An application depends on exactly one database package
  // (`@prisma/orm-postgres`); its `defineConfig` wires the family,
  // target, adapter, driver, and PSL provider internally.
  orm: ormConfig({
    contract: './prisma/schema.prisma',
    output: 'src/prisma',
    extensions: [cipherstash],
    migrations: {
      dir: 'migrations',
    },
    // `contract emit` does not need a database connection; only
    // `prisma db migrate` does. We pass `connection` through when
    // `DATABASE_URL` is set so the same config supports every CLI
    // subcommand, and let `prisma db migrate` error explicitly if the
    // connection is missing.
    ...(databaseUrl ? { db: { connection: databaseUrl } } : {}),
  }),
})
