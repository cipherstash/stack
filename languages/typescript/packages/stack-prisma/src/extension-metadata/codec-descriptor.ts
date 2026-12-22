/**
 * The Postgres codec descriptor that every EQL (Encrypt Query Language) v3
 * codec registers through.
 *
 * Both planes use this descriptor. `./codec-metadata` builds the SDK-free
 * set that the contract emitter and the migration planner read.
 * `../v3/codec-runtime-v3` builds the SDK-bound set that encrypts and
 * decrypts. The two sets differ only in the codec their factory returns.
 * So traits, data type, parameters, and JSON projection cannot differ
 * between them.
 *
 * This module imports neither the envelope nor the SDK, because the control
 * plane loads it.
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
 * The params that v3 authoring emits for each domain, as a static
 * `typeParams` block. The params only describe the domain. The codec
 * ignores them, because the domain already fixes the capability set.
 *
 * The params are the codec's own keys and not parameters of the data type.
 * A data type's parameters are the ones its SQL name is written with, and an
 * EQL v3 domain's name takes none.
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
   * `CodecTrait` union. The cipherstash traits use the extension's private
   * `cipherstash:` namespace. So a framework built-in that a trait enables
   * can never attach to an encrypted column. One such built-in is `eq`,
   * rendered as SQL `=`. The framework treats traits as opaque strings at
   * run time, so the type assertion affects type checking only.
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
   * The identity projection. A v3 column is a Postgres domain over `jsonb`
   * whose stored value is the serialised EQL payload. So the target's native
   * JSON conversion already returns that payload unchanged. Decrypting
   * inside the database is impossible by design, so the projection can only
   * be the ciphertext document.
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
