/**
 * Set up the Prisma 8 Postgres runtime with the cipherstash extension
 * for EQL (Encrypt Query Language) v3, in one call.
 *
 * `cipherstashFromStack({ contractJson })` derives the v3 encryption
 * schemas from the contract, with one `public.eql_v3_*` domain for each
 * column. The call then builds the `@cipherstash/stack` encryption client
 * from your `CS_*` environment variables or your local profile, and the
 * SDK adapter. The call returns arrays that you can spread into
 * `extensions` and `middleware`. Override `schemasV3` only if you have
 * tables that the contract does not model.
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
