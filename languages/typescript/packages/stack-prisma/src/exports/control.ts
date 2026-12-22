/**
 * Control-plane descriptor for the CipherStash extension.
 *
 * The package follows the contract-space layout. The pipeline that
 * application authors use also emits the extension's contract and
 * migrations:
 *
 *   - `prisma contract emit` writes `<package>/src/contract.{json,d.ts}`.
 *   - `prisma migration plan` writes `<package>/migrations/<dir>/...`.
 *
 * The descriptor imports those JSON artefacts with JSON-import declarations.
 * So the consuming application's module resolver finds them, and nothing
 * here assumes a filesystem layout. From them the descriptor builds the
 * canonical
 * {@link import('@prisma/orm-framework/components/control').MigrationPackage}
 * shape for the framework's runner and verifier.
 *
 * The descriptor sets `contractSpace.{contractJson,migrations,headRef}` from
 * the on-disk artefacts that `build:contract-space` emits.
 *
 * There are no codec control hooks. A column's SQL type comes from its
 * codec's data type (`../extension-metadata/data-types`). The v3 domains
 * include their own index metadata. So adding or dropping an encrypted
 * column needs no search-config operation.
 *
 * @see `docs/architecture docs/adrs/ADR 212 - Contract spaces.md`
 *   (contract-space package layout convention).
 */

import type { SqlStorage } from '@prisma/orm-family-sql/contract/types'
import type { SqlControlExtensionDescriptor } from '@prisma/orm-family-sql/family/control'
import type { Contract } from '@prisma/orm-framework/contract/types'
import { contractSpaceFromJson } from '@prisma/orm-toolchain/migration-tools/spaces'
import v3BaselineMetadata from '../../migrations/20260601T0100_install_eql_v3_bundle/migration.json' with {
  type: 'json',
}
import v3BaselineOps from '../../migrations/20260601T0100_install_eql_v3_bundle/ops.json' with {
  type: 'json',
}
import v3Upgrade302Metadata from '../../migrations/20260720T0000_upgrade_eql_v3_3_0_2/migration.json' with {
  type: 'json',
}
import v3Upgrade302Ops from '../../migrations/20260720T0000_upgrade_eql_v3_3_0_2/ops.json' with {
  type: 'json',
}
import v3Upgrade304Metadata from '../../migrations/20260728T0000_upgrade_eql_v3_3_0_4/migration.json' with {
  type: 'json',
}
import v3Upgrade304Ops from '../../migrations/20260728T0000_upgrade_eql_v3_3_0_4/ops.json' with {
  type: 'json',
}
import v3Upgrade305Metadata from '../../migrations/20260814T0000_upgrade_eql_v3_3_0_5/migration.json' with {
  type: 'json',
}
import v3Upgrade305Ops from '../../migrations/20260814T0000_upgrade_eql_v3_3_0_5/ops.json' with {
  type: 'json',
}
import v3Upgrade306Metadata from '../../migrations/20261002T0000_upgrade_eql_v3_3_0_6/migration.json' with {
  type: 'json',
}
import v3Upgrade306Ops from '../../migrations/20261002T0000_upgrade_eql_v3_3_0_6/ops.json' with {
  type: 'json',
}
import v3Upgrade310Metadata from '../../migrations/20261005T0000_upgrade_eql_v3_3_1_0/migration.json' with {
  type: 'json',
}
import v3Upgrade310Ops from '../../migrations/20261005T0000_upgrade_eql_v3_3_1_0/ops.json' with {
  type: 'json',
}
import headRef from '../../migrations/refs/head.json' with { type: 'json' }
import endContractJson from '../../migrations/snapshots/64d4b64f45a5eed5da75f456d92729b2412d5c23b7d6f01bafaa8bdb542016de/contract.json' with {
  type: 'json',
}
import contractJson from '../contract.json' with { type: 'json' }
import { CIPHERSTASH_SPACE_ID } from '../extension-metadata/constants'
import {
  CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
  CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
} from '../extension-metadata/constants-v3'
import { cipherstashPackMeta } from '../extension-metadata/descriptor-meta'

/**
 * One bundled migration. Every migration of this space ends at the same
 * contract, because the EQL (Encrypt Query Language) bundle adds no contract
 * storage. So the migrations share the one snapshot. Prisma 8.0.0-rc.29 and
 * later store that end contract in the database. Earlier releases ignore
 * the field.
 */
function bundledMigration(dirName: string, metadata: unknown, ops: unknown) {
  return { dirName, metadata, ops, endContractJson }
}

const cipherstashContractSpace = contractSpaceFromJson<Contract<SqlStorage>>({
  spaceId: CIPHERSTASH_SPACE_ID,
  contractJson,
  migrations: [
    // The v3 bundle baseline is the first migration, because the package
    // supports only EQL v3. The baseline is an invariant-only edge: it goes
    // from `from: null` to the empty-storage hash. The bundle creates
    // `public.eql_v3_*` domains and `eql_v3.*` functions, but no
    // contract-space storage.
    //
    // The descriptor uses the committed artefacts unchanged. At emit time,
    // the install SQL is written into `ops.json`, with its digest verified
    // against the pinned `@cipherstash/eql` release (see
    // `../migration/eql-bundle-v3.ts`). So the descriptor's migration
    // identity is byte-identical to three things:
    //
    //   - the committed artefact
    //   - the copy that the CLI seed phase writes into a consumer's
    //     `migrations/cipherstash/`
    //   - what `verifyMigrationHash` checks again on every disk read
    bundledMigration(
      CIPHERSTASH_V3_BASELINE_MIGRATION_NAME,
      v3BaselineMetadata,
      v3BaselineOps,
    ),
    // A distinct invariant is required for upgrades: databases that already
    // recorded the baseline marker must still install the pinned 3.0.2 SQL.
    bundledMigration(
      CIPHERSTASH_V3_302_UPGRADE_MIGRATION_NAME,
      v3Upgrade302Metadata,
      v3Upgrade302Ops,
    ),
    // 3.0.4 upgrade edge — for databases installed at 3.0.0/3.0.2. Fresh
    // databases never walk it: the re-emitted baseline bakes the pinned
    // bundle and carries this invariant itself.
    bundledMigration(
      CIPHERSTASH_V3_304_UPGRADE_MIGRATION_NAME,
      v3Upgrade304Metadata,
      v3Upgrade304Ops,
    ),
    // 3.0.5 upgrade edge — same shape, for databases installed at any
    // earlier bundle.
    bundledMigration(
      CIPHERSTASH_V3_305_UPGRADE_MIGRATION_NAME,
      v3Upgrade305Metadata,
      v3Upgrade305Ops,
    ),
    bundledMigration(
      CIPHERSTASH_V3_306_UPGRADE_MIGRATION_NAME,
      v3Upgrade306Metadata,
      v3Upgrade306Ops,
    ),
    // The release the baseline currently bakes.
    bundledMigration(
      CIPHERSTASH_V3_310_UPGRADE_MIGRATION_NAME,
      v3Upgrade310Metadata,
      v3Upgrade310Ops,
    ),
  ],
  headRef,
})

const cipherstashExtensionDescriptor: SqlControlExtensionDescriptor<'postgres'> =
  {
    // Spread the pack metadata first, so it supplies `kind`, `id`,
    // `familyId`, `targetId`, `version`, `authoring`, `dataTypes`, and
    // `types`. Then add the contract space.
    ...cipherstashPackMeta,
    contractSpace: cipherstashContractSpace,
    create: () => ({
      familyId: 'sql' as const,
      targetId: 'postgres' as const,
    }),
  }

export { cipherstashExtensionDescriptor }
export default cipherstashExtensionDescriptor
