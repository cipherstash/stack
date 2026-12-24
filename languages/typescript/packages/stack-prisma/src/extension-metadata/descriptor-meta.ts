/**
 * Pack metadata for the cipherstash extension.
 *
 * The metadata block here is serialised into the `extensions.cipherstash`
 * slot of `contract.json` at emit time.
 *
 * The block uses no SDK. At execution time, the runtime descriptor adds the
 * SDK-bound codec descriptors. The `codecDescriptors` slot here uses the
 * metadata-only target descriptors from `./codec-metadata`. That is enough,
 * because pack-meta consumers only read codec metadata: `codecId`,
 * `dataType`, `traits`, `renderOutputType`, and JSON projection.
 *
 * Converting a value always uses the SDK-bound v3 codecs that
 * `createV3CodecDescriptors` produces (see `../v3/codec-runtime-v3`).
 *
 * The control descriptor in `../exports/control.ts` spreads this pack
 * metadata. So the framework's contract emitter gets `authoring`,
 * `dataTypes`, and `types.codecTypes.codecDescriptors` together with the
 * contract space.
 */

import { cipherstashAuthoringTypes } from '../contract-authoring'
import { cipherstashV3CodecDescriptors } from './codec-metadata'
import {
  CIPHERSTASH_EXTENSION_VERSION,
  CIPHERSTASH_SPACE_ID,
} from './constants'
import { cipherstashV3DataTypes } from './data-types'

export { CIPHERSTASH_EXTENSION_VERSION }

export const cipherstashPackMeta = {
  kind: 'extension',
  id: CIPHERSTASH_SPACE_ID,
  familyId: 'sql',
  targetId: 'postgres',
  version: CIPHERSTASH_EXTENSION_VERSION,
  authoring: {
    type: cipherstashAuthoringTypes,
  },
  // EQL (Encrypt Query Language) v3: one data type for each catalog
  // domain, derived (see `data-types.ts`). A contract column stores the id of
  // its type. The planner writes the column's SQL type from the declaration.
  dataTypes: cipherstashV3DataTypes,
  types: {
    codecTypes: {
      codecDescriptors: [
        // EQL v3 — all 40 catalog domains, derived (see codec-metadata.ts).
        ...cipherstashV3CodecDescriptors,
      ],
      // Drives the contract emitter to add
      //   `import type { CodecTypes as CipherstashTypes } from '@cipherstash/stack-prisma/codec-types'`
      // and to intersect `CipherstashTypes` into the generated
      // `CodecTypes` type alias. Without this slot the codec-id-keyed
      // type lookups (`CodecTypes['cipherstash/eql-v3/eql_v3_text@1']`)
      // collapse to `unknown` on the consumer side, and the
      // trait-dispatched operators (`eqlGt`, …) never surface on real
      // model accessors. Mirrors pgvector's `import:` slot.
      import: {
        package: '@cipherstash/stack-prisma/codec-types',
        named: 'CodecTypes',
        alias: 'CipherstashTypes',
      },
      // `renderOutputType` returns the bare envelope type name (e.g.
      // `EncryptedString`, `EncryptedNumber`) for parameterized
      // cipherstash columns; the contract emitter needs to import each
      // type alongside its occurrence so the generated `.d.ts`
      // typechecks cleanly. Mirrors pgvector's `Vector` typeImports
      // declaration.
      typeImports: [
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedString',
          alias: 'EncryptedString',
        },
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedBigInt',
          alias: 'EncryptedBigInt',
        },
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedDate',
          alias: 'EncryptedDate',
        },
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedBoolean',
          alias: 'EncryptedBoolean',
        },
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedJson',
          alias: 'EncryptedJson',
        },
        // v3-only envelope (every numeric v3 domain renders as
        // `EncryptedNumber`; the other v3 domains reuse the
        // version-neutral envelope classes already imported above).
        {
          package: '@cipherstash/stack-prisma/runtime',
          named: 'EncryptedNumber',
          alias: 'EncryptedNumber',
        },
      ],
    },
    queryOperationTypes: {
      import: {
        package: '@cipherstash/stack-prisma/operation-types',
        named: 'QueryOperationTypes',
        alias: 'CipherstashQueryOperationTypes',
      },
    },
  },
} as const
