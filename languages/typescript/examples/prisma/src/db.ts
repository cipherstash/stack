/**
 * Wire the Prisma 8 Postgres runtime with the cipherstash EQL v3
 * extension in one call.
 *
 * `cipherstashFromStack({ contractJson })` derives the v3 encryption
 * schemas from the contract (one `public.eql_v3_*` domain per column),
 * constructs the `@cipherstash/stack` encryption client against
 * your `CS_*` env vars or local profile, builds the SDK adapter, and
 * returns ready-to-spread arrays for `extensions` and `middleware`.
 * Override `schemasV3` only if you have additional tables the contract
 * does not model.
 */

import 'dotenv/config'

import { cipherstashFromStack } from '@cipherstash/stack-prisma/v3'
import postgres from '@prisma/orm-postgres/runtime'
import { contractFromJson } from '@prisma/orm-postgres/static'

import type { Contract } from './prisma/contract.d'
import contractJson from './prisma/contract.json' with { type: 'json' }

// The Prisma client takes the contract as a typed value, made once from the
// emitted JSON. `cipherstashFromStack` reads the JSON itself.
export const contract = contractFromJson<Contract>(contractJson)

const cipherstash = await cipherstashFromStack({ contractJson })

export const db = postgres({
  contract,
  extensions: cipherstash.extensions,
  middleware: cipherstash.middleware,
})
