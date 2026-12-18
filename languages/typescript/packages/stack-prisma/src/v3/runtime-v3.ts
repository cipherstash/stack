/**
 * The v3 runtime extension descriptor —
 * `createCipherstashV3RuntimeDescriptor({ sdk })`, exported from
 * `../exports/runtime.ts` as the package's only runtime descriptor.
 *
 * Composes the SDK-bound v3 codec descriptors (Task 4, one per catalog
 * domain) and the v3 query operations (Task 6) into a single
 * `SqlRuntimeExtensionDescriptor<'postgres'>`.
 *
 * ## Descriptor id = the PACK id (`cipherstash`), version = v3's own
 *
 * The runtime asserts every extension pack the contract declares has a
 * runtime descriptor with a MATCHING ID
 * (`assertExecutionStackContractRequirements` in sql-runtime's
 * `sql-context.ts`). The contract is emitted by the cipherstash control
 * descriptor, whose pack id is `CIPHERSTASH_SPACE_ID`
 * (`'cipherstash'`) — so the v3 runtime descriptor must present that id
 * too, or `postgres<Contract>({...})` rejects the contract at startup
 * with `RUNTIME.MISSING_EXTENSION_PACK`. The descriptor's VERSION
 * carries v3's own identity (`CIPHERSTASH_V3_EXTENSION_VERSION`), and
 * every registered method wears the `eql*` prefix (pinned in
 * `test/v3/operator-gating-v3.test.ts`).
 *
 * The v3 bulk-encrypt middleware ships separately
 * (`bulkEncryptMiddlewareV3(sdk)`) because
 * `SqlRuntimeExtensionDescriptor` does not own a middleware slot.
 */

import type { SqlRuntimeExtensionDescriptor } from '@prisma/orm-family-sql/runtime'
import type { CipherstashSdk } from '../execution/sdk'
import { CIPHERSTASH_SPACE_ID } from '../extension-metadata/constants'
import { CIPHERSTASH_V3_EXTENSION_VERSION } from '../extension-metadata/constants-v3'
import { cipherstashV3DataTypes } from '../extension-metadata/data-types'
import { createV3CodecDescriptors } from './codec-runtime-v3'
import { cipherstashV3QueryOperations } from './operators-v3'

export interface CreateCipherstashV3RuntimeDescriptorOptions {
  readonly sdk: CipherstashSdk
}

/**
 * Compose the SDK-bound v3 codec descriptors + query operations into a
 * single `SqlRuntimeExtensionDescriptor<'postgres'>`.
 *
 * The descriptor is per-SDK: each codec captures the SDK for the
 * read-side decrypt path. Multi-tenant deployments construct one
 * descriptor per tenant SDK so per-tenant key material never crosses
 * runtimes (same contract as v2).
 */
export function createCipherstashV3RuntimeDescriptor(
  opts: CreateCipherstashV3RuntimeDescriptorOptions,
): SqlRuntimeExtensionDescriptor<'postgres'> {
  const descriptors = createV3CodecDescriptors(opts.sdk)

  return {
    kind: 'extension' as const,
    // The PACK id, not CIPHERSTASH_V3_SPACE_ID — see the module header.
    id: CIPHERSTASH_SPACE_ID,
    version: CIPHERSTASH_V3_EXTENSION_VERSION,
    // The types the codecs below name; the runtime refuses a codec whose
    // data type no component registers.
    dataTypes: cipherstashV3DataTypes,
    familyId: 'sql' as const,
    targetId: 'postgres' as const,
    types: {
      codecTypes: {
        codecDescriptors: descriptors,
      },
    },
    codecs: () => descriptors,
    queryOperations: () => cipherstashV3QueryOperations(),
    create() {
      return {
        familyId: 'sql' as const,
        targetId: 'postgres' as const,
      }
    },
  }
}
