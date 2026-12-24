/**
 * The v3 runtime extension descriptor:
 * `createCipherstashV3RuntimeDescriptor({ sdk })`. `../exports/runtime.ts`
 * exports it as the package's only runtime descriptor.
 *
 * The function combines two things into a single
 * `SqlRuntimeExtensionDescriptor<'postgres'>`:
 *
 *   - the SDK-bound v3 codec descriptors, one for each catalog domain
 *   - the v3 query operations
 *
 * ## The pack's id (`cipherstash`) and v3's own version
 *
 * The runtime asserts that every extension pack the contract declares has a
 * runtime descriptor with a matching id. The check is
 * `assertExecutionStackContractRequirements` in sql-runtime's
 * `sql-context.ts`. The cipherstash control descriptor emits the contract,
 * and its pack id is `CIPHERSTASH_SPACE_ID` (`'cipherstash'`). So the v3
 * runtime descriptor must have that id too. Otherwise `postgres({...})`
 * rejects the contract at startup with `RUNTIME.MISSING_EXTENSION_PACK`.
 *
 * The descriptor's version is v3's own
 * (`CIPHERSTASH_V3_EXTENSION_VERSION`). Every registered method has the
 * `eql*` prefix. `test/v3/operator-gating-v3.test.ts` checks the prefix.
 *
 * The v3 bulk-encrypt middleware is separate
 * (`bulkEncryptMiddlewareV3(sdk)`), because
 * `SqlRuntimeExtensionDescriptor` has no place for a middleware.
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
    // The types that the codecs below name. The runtime refuses a codec
    // whose data type no component registers.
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
