/**
 * The Postgres codec descriptor every EQL v3 codec registers through.
 *
 * Both planes use it: `./codec-metadata` builds the SDK-free set the
 * contract emitter and the migration planner read, and
 * `../v3/codec-runtime-v3` builds the SDK-bound set that encrypts and
 * decrypts. They differ only in the codec their factory returns, so traits,
 * data type, parameters and JSON projection cannot drift between them.
 *
 * Envelope-free and SDK-free: the control plane loads this module.
 */

import type { ProjectionExpr } from '@prisma/orm-family-sql/relational-core/ast'
import type {
  Codec,
  CodecInstanceContext,
  CodecTrait,
} from '@prisma/orm-framework/components/codec'
import { PostgresCodecDescriptor } from '@prisma/orm-target-postgres/target/codec-descriptor'
import { type as arktype } from 'arktype'
import { envelopeTypeNameForCastAs, type V3DomainMeta } from '../v3/catalog'
import { v3TraitsForCapabilities } from './constants-v3'
import { v3DataTypeForCodecId } from './data-types'

/**
 * Per-domain params emitted by v3 authoring as a static `typeParams`
 * block. Purely descriptive: the codec ignores them, because the domain
 * already fixes the capability set.
 *
 * They are the codec's own keys and not parameters of the data type. A data
 * type's parameters are the ones its SQL name is written with, and an EQL v3
 * domain's name takes none.
 */
export interface CipherstashV3CodecParams {
  readonly castAs: string
  readonly capabilities: object
}

export const cipherstashV3ParamsSchema = arktype({
  castAs: 'string',
  capabilities: 'object',
})

/** The codec a descriptor's factory returns. */
export type V3CodecInstance = Codec<
  string,
  readonly CodecTrait[],
  unknown,
  unknown
>

export class CipherstashV3CodecDescriptor extends PostgresCodecDescriptor<CipherstashV3CodecParams> {
  override readonly codecId: string
  override readonly dataType
  /**
   * `CodecDescriptor.traits` is typed against the framework's closed
   * `CodecTrait` union; the cipherstash traits live in the
   * extension-private `cipherstash:` namespace so trait-gated framework
   * built-ins (e.g. `eq` → SQL `=`) can never attach to encrypted columns.
   * The framework treats traits as opaque strings at run time, so the
   * assertion is a type-level adapter only.
   */
  override readonly traits: readonly CodecTrait[]
  override readonly paramsSchema = cipherstashV3ParamsSchema
  /** An EQL payload document is always a JSON object. */
  override readonly jsonType = 'object' as const
  override readonly enumRefusal =
    'An enum stores its members in plaintext, and this column is encrypted. Use an enum on a column that is not encrypted.'

  readonly #typeName: string
  readonly #makeCodec: (
    descriptor: CipherstashV3CodecDescriptor,
  ) => V3CodecInstance
  // The codec is stateless across params, so one instance per domain
  // serves every column.
  #codec: V3CodecInstance | undefined

  constructor(
    codecId: string,
    meta: V3DomainMeta,
    makeCodec: (descriptor: CipherstashV3CodecDescriptor) => V3CodecInstance,
  ) {
    super()
    this.codecId = codecId
    this.dataType = v3DataTypeForCodecId(codecId).id
    this.traits = v3TraitsForCapabilities(
      meta.capabilities,
    ) as readonly CodecTrait[]
    this.#typeName = envelopeTypeNameForCastAs(meta.castAs)
    this.#makeCodec = makeCodec
    // Prisma's emitter stores this method detached from the descriptor and
    // calls it with no `this`, so it is bound here. Unbound, every
    // `prisma contract emit` over an encrypted column fails reading
    // `#typeName` of undefined.
    this.renderOutputType = this.renderOutputType.bind(this)
  }

  override renderOutputType(_params: CipherstashV3CodecParams): string {
    return this.#typeName
  }

  /**
   * The identity: a v3 column is a Postgres domain over `jsonb` whose stored
   * value IS the serialised EQL payload, so the target's native JSON
   * conversion already yields it verbatim. Decrypting inside the database is
   * impossible by design, so the ciphertext document is the only honest
   * projection.
   */
  protected override jsonProjection(
    expression: ProjectionExpr,
  ): ProjectionExpr {
    return expression
  }

  override factory(
    _params: CipherstashV3CodecParams,
  ): (ctx: CodecInstanceContext) => V3CodecInstance {
    return () => {
      this.#codec ??= this.#makeCodec(this)
      return this.#codec
    }
  }
}
