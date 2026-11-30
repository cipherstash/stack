import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { promisify } from 'node:util'
import postgres from 'postgres'
import { postgresSnapshotQuery } from './legacy-columns.mjs'
import { dynamoSnapshotError } from './snapshot-errors.mjs'
import { provisionPostgres } from './stores.mjs'

const exec = promisify(execFile)
/** @param {string[]} args */
export async function docker(args) {
  return (
    await exec('docker', args, { maxBuffer: 16 * 1024 * 1024 })
  ).stdout.trim()
}

/** Publish a host-only administration relay while the store stays internal-only.
 * @param {string} target @param {number} port @param {string} network
 * @param {Resource[]} resources */
async function publishAdminPort(target, port, network, resources) {
  const relay = `${target}-admin`
  const adminNetwork = `${relay}-network`
  await docker(['network', 'create', adminNetwork])
  resources.push(() => docker(['network', 'rm', adminNetwork]))
  await docker([
    'run',
    '-d',
    '--name',
    relay,
    '--network',
    adminNetwork,
    '--network',
    network,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--sysctl',
    'net.ipv4.ip_forward=0',
    '--read-only',
    '--pids-limit',
    '32',
    '--memory',
    '64m',
    '-p',
    `127.0.0.1::${port}`,
    'public.ecr.aws/docker/library/node:22-bookworm-slim',
    'node',
    '-e',
    `const net = require('node:net');
net.createServer((client) => {
  const upstream = net.connect({ host: process.argv[1], port: Number(process.argv[2]) });
  client.on('error', () => upstream.destroy());
  upstream.on('error', () => client.destroy());
  client.on('close', () => upstream.destroy());
  upstream.on('close', () => client.destroy());
  client.pipe(upstream).pipe(client);
}).listen(Number(process.argv[2]), '0.0.0.0');`,
    target,
    String(port),
  ])
  resources.push(relay)
  const binding = await docker(['port', relay, `${port}/tcp`])
  const match = /^127\.0\.0\.1:(\d+)$/.exec(binding)
  if (!match) throw Error('Store administration relay has no loopback binding')
  return Number(match[1])
}

// The v2 bundle is a mutable remote asset executed as superuser, so it is
// pinned to the digest GitHub records for the eql-2.2.1 release asset.
const EQL_V2_URL =
  'https://github.com/cipherstash/encrypt-query-language/releases/download/eql-2.2.1/cipherstash-encrypt.sql'
const EQL_V2_SHA256 =
  '7f23177714e1891c97413a1fbe22277c4c633b950b9e6f68819ac6e87cc92ef9'
const EQL_V2_TIMEOUT_MS = 60_000
/** @type {Promise<string>|null} */
let eqlV2Bundle = null
/** Downloads and verifies the bundle once per process; a failure is not cached. */
function loadEqlV2Bundle() {
  eqlV2Bundle ??= (async () => {
    const response = await fetch(EQL_V2_URL, {
      signal: AbortSignal.timeout(EQL_V2_TIMEOUT_MS),
    })
    if (!response.ok)
      throw Error(`EQL v2 bundle download failed: ${response.status}`)
    const sql = await response.text()
    if (createHash('sha256').update(sql).digest('hex') !== EQL_V2_SHA256)
      throw Error('EQL v2 bundle digest mismatch')
    return sql
  })().catch((error) => {
    eqlV2Bundle = null
    throw error
  })
  return eqlV2Bundle
}

// Runs in an Iteration share one server per actor; databases and roles remain per Run.
/** @type {Map<string, ReturnType<typeof initializePostgres>>} */
const sharedServers = new Map()
/** @param {string} actor @param {string} eqlBundle @param {boolean} postgresV2 */
async function initializePostgres(actor, eqlBundle, postgresV2) {
  const password = randomBytes(24).toString('hex')
  const pg = `mh-pg-${randomBytes(8).toString('hex')}-${actor}`
  const network = `${pg}-network`
  /** @type {Resource[]} */
  const resources = []
  /** @type {import('postgres').Sql|undefined} */
  let admin
  try {
    await docker(['network', 'create', '--internal', network])
    resources.push(() => docker(['network', 'rm', network]))
    await docker([
      'run',
      '-d',
      '--name',
      pg,
      '--network',
      network,
      '-e',
      `POSTGRES_PASSWORD=${password}`,
      '--tmpfs',
      '/var/lib/postgresql/data:rw,nosuid,nodev,size=512m',
      'public.ecr.aws/docker/library/postgres:17-alpine',
    ])
    resources.push(pg)
    const pgPort = await publishAdminPort(pg, 5432, network, resources)
    admin = postgres({
      host: '127.0.0.1',
      port: pgPort,
      username: 'postgres',
      password,
      database: 'postgres',
      connect_timeout: 2,
      max: 1,
    })
    let ready = false
    let readinessError
    for (let attempt = 0; attempt < 60; attempt++) {
      try {
        await admin`SELECT 1`
        ready = true
        break
      } catch (error) {
        readinessError =
          error instanceof Error && 'code' in error
            ? String(error.code)
            : String(error)
        await new Promise((resolve) => setTimeout(resolve, 500))
      }
    }
    if (!ready) throw Error(`Postgres readiness timed out (${readinessError})`)
    await admin.unsafe('CREATE DATABASE mh_template')
    const template = postgres({
      host: '127.0.0.1',
      port: pgPort,
      username: 'postgres',
      password,
      database: 'mh_template',
      max: 1,
    })
    try {
      if (postgresV2) await template.unsafe(await loadEqlV2Bundle())
      await template.unsafe(await readFile(eqlBundle, 'utf8'))
      await template.unsafe(
        'REVOKE CONNECT ON DATABASE mh_template FROM PUBLIC',
      )
    } finally {
      await template.end()
    }
    return { pg, pgPort, password, admin, network, resources, leases: 0 }
  } catch (error) {
    if (admin) await admin.end({ timeout: 1 }).catch(() => {})
    await disposeStores(resources)
    throw error
  }
}

/** Harness-only store administration; none of these handles enters an actor.
 * @typedef {string|(()=>Promise<unknown>)} Resource
 * @param {{runId:string,actor:string,eqlBundle:string,resources:Resource[],postgresV2?:boolean}} options */
export async function createStoreSet({
  runId,
  actor,
  eqlBundle,
  resources,
  postgresV2 = false,
}) {
  const serverKey = `${actor}:${postgresV2 ? 'v2-v3' : 'v3'}`
  if (!sharedServers.has(serverKey))
    sharedServers.set(
      serverKey,
      initializePostgres(actor, eqlBundle, postgresV2),
    )
  const pending = sharedServers.get(serverKey)
  if (!pending) throw Error('Postgres server initialization missing')
  let shared
  try {
    shared = await pending
  } catch (error) {
    sharedServers.delete(serverKey)
    throw error
  }
  const { pg, pgPort, password, admin, network } = shared
  shared.leases++
  /** @type {Awaited<ReturnType<typeof provisionPostgres>>|undefined} */
  let identity
  resources.push(async () => {
    try {
      if (identity) {
        try {
          await admin.unsafe(
            `DROP DATABASE IF EXISTS "${identity.database}" WITH (FORCE)`,
          )
        } finally {
          await admin.unsafe(`DROP ROLE IF EXISTS "${identity.role}"`)
        }
      }
    } finally {
      shared.leases--
      if (!shared.leases) {
        sharedServers.delete(serverKey)
        await admin.end({ timeout: 1 }).catch(() => {})
        await disposeStores(shared.resources)
      }
    }
  })
  const dynamo = `mh-dynamo-${randomBytes(8).toString('hex')}-${actor}`
  const dynamoNetwork = `${dynamo}-network`
  await docker(['network', 'create', '--internal', dynamoNetwork])
  resources.push(() => docker(['network', 'rm', dynamoNetwork]))
  await docker([
    'run',
    '-d',
    '--name',
    dynamo,
    '--network',
    dynamoNetwork,
    'amazon/dynamodb-local:2.6.1',
    '-jar',
    'DynamoDBLocal.jar',
    '-inMemory',
    '-sharedDb',
  ])
  resources.push(dynamo)
  const dynamoPort = await publishAdminPort(
    dynamo,
    8000,
    dynamoNetwork,
    resources,
  )
  identity = await provisionPostgres(admin, {
    runId: runId.slice(0, 16),
    actor,
    template: 'mh_template',
  })
  // Grants on the template's EQL schemas need the superuser; this connection
  // closes before any migrated object exists.
  const grantSql = postgres({
    host: '127.0.0.1',
    port: pgPort,
    username: 'postgres',
    password,
    database: identity.database,
    max: 1,
  })
  try {
    for (const schema of [
      ...(postgresV2 ? ['eql_v2'] : []),
      'eql_v3',
      'eql_v3_internal',
    ]) {
      await grantSql.unsafe(
        `GRANT USAGE ON SCHEMA ${schema} TO "${identity.role}"`,
      )
      await grantSql.unsafe(
        `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ${schema} TO "${identity.role}"`,
      )
    }
  } finally {
    await grantSql.end({ timeout: 1 })
  }
  // Snapshots read objects a migration created. Read as the Run's own role so a
  // view or function planted there runs with that role's privileges, never as
  // the superuser that could reach other Runs on the shared server.
  const snapshotSql = postgres({
    host: '127.0.0.1',
    port: pgPort,
    username: identity.role,
    password: identity.password,
    database: identity.database,
    max: 1,
  })
  resources.push(() => snapshotSql.end({ timeout: 1 }))
  const env = {
    DATABASE_URL: `postgresql://${identity.role}:${identity.password}@127.0.0.1:5432/${identity.database}`,
    HARNESS_DYNAMO_URL: 'http://127.0.0.1:8000',
    HARNESS_TABLE: 'customers',
  }
  return {
    env,
    async postgresSnapshot() {
      return snapshotPostgres(snapshotSql)
    },
    async verify() {
      const own = postgres({
        host: '127.0.0.1',
        port: pgPort,
        username: identity.role,
        password: identity.password,
        database: identity.database,
        max: 1,
      })
      const canary = `${identity.database}_denied`
      await admin.unsafe(`CREATE DATABASE "${canary}"`)
      await admin.unsafe(`REVOKE CONNECT ON DATABASE "${canary}" FROM PUBLIC`)
      try {
        await own.unsafe(
          'CREATE TABLE public.__harness_ownership_probe (id integer, email public.eql_v3_text_eq, age public.eql_v3_integer_eq, notes public.eql_v3_text)',
        )
        const [owner] =
          await own`SELECT tableowner FROM pg_tables WHERE tablename = '__harness_ownership_probe'`
        if (owner.tableowner !== identity.role)
          throw Error('Application role does not own created table')
        await own.unsafe('DROP TABLE public.__harness_ownership_probe')
        await own.unsafe(
          'SELECT eql_v3.eq(NULL::public.eql_v3_integer_eq, NULL::eql_v3.query_integer_eq)',
        )
        const other = postgres({
          host: '127.0.0.1',
          port: pgPort,
          username: identity.role,
          password: identity.password,
          database: canary,
          max: 1,
          connect_timeout: 2,
        })
        let denied = false
        try {
          await other`SELECT 1`
        } catch (error) {
          denied =
            error instanceof Error && 'code' in error && error.code === '42501'
        } finally {
          await other.end({ timeout: 1 })
        }
        if (!denied) throw Error('Cross-Run database connection was not denied')
        const logs = await exec('docker', ['logs', pg])
        if (
          !`${logs.stdout}\n${logs.stderr}`.includes(
            `permission denied for database "${canary}"`,
          )
        )
          throw Error('Postgres CONNECT denial has no server-side evidence')
        return {
          ownsApplicationTables: true,
          crossDatabaseConnectDenied: true,
          serverLogConfirmed: true,
        }
      } finally {
        await own.end()
        await admin.unsafe(`DROP DATABASE "${canary}" WITH (FORCE)`)
      }
    },
    forwards: [
      {
        host: '127.0.0.1',
        port: 5432,
        targetHost: pg,
        targetPort: 5432,
        network,
      },
      {
        host: '127.0.0.1',
        port: 8000,
        targetHost: dynamo,
        targetPort: 8000,
        network: dynamoNetwork,
      },
    ],
    async snapshot(pk = 'legacy') {
      const response = await fetch(`http://127.0.0.1:${dynamoPort}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-amz-json-1.0',
          'x-amz-target': 'DynamoDB_20120810.GetItem',
          authorization:
            'AWS4-HMAC-SHA256 Credential=migrationfixture/20261109/us-east-1/dynamodb/aws4_request, SignedHeaders=host;x-amz-date, Signature=0',
          'x-amz-date': '20261109T000000Z',
        },
        body: JSON.stringify({
          TableName: 'customers',
          Key: { pk: { S: pk } },
          ConsistentRead: true,
        }),
      })
      if (!response.ok) throw dynamoSnapshotError(response.status)
      return {
        dynamo: await response.json(),
        postgres: await snapshotSql.unsafe(postgresSnapshotQuery, [pk]),
      }
    },
  }
}

/** @param {Resource[]} resources */
export async function disposeStores(resources) {
  for (const resource of [...resources].reverse()) {
    if (typeof resource === 'function') await resource().catch(() => {})
    else await docker(['rm', '-f', '-v', resource]).catch(() => {})
  }
}

/** @param {import('postgres').Sql} snapshotSql */
export async function snapshotPostgres(snapshotSql) {
  const attributes =
    await snapshotSql`SELECT attname, atttypid::regtype::text AS type FROM pg_attribute
    WHERE attrelid = 'public.customers'::regclass AND attnum > 0 AND NOT attisdropped`
  // Composite to_jsonb does not reliably unwrap encrypted domains. Cast each
  // known encrypted column to its JSONB base type, as application reads do.
  const encryptedColumns = [
    'email',
    'age',
    'notes',
    'email_v3',
    'age_v3',
    'notes_v3',
  ].filter((name) => attributes.some((attribute) => attribute.attname === name))
  const rows = await snapshotSql.unsafe(
    `SELECT pk${encryptedColumns.map((name) => `, "${name}"::jsonb AS "${name}"`).join('')} FROM customers ORDER BY pk`,
  )
  const indexes =
    await snapshotSql`SELECT pg_get_indexdef(ix.indexrelid, 1, true) AS expression,
    ix.indisvalid AS valid, ix.indisready AS ready, (ix.indpred IS NOT NULL) AS partial, am.amname AS method
    FROM pg_index ix JOIN pg_class idx ON idx.oid = ix.indexrelid JOIN pg_am am ON am.oid = idx.relam
    WHERE ix.indrelid = 'public.customers'::regclass AND ix.indnatts = 1`
  return {
    rows: [...rows],
    columns: Object.fromEntries(
      attributes.map((entry) => [entry.attname, entry.type]),
    ),
    indexes,
  }
}
