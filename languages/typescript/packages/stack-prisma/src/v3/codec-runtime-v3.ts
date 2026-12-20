/**
 * v3 runtime codecs — one parameterized codec descriptor per catalog
 * domain, derived from `V3_DOMAIN_META_BY_CODEC_ID` (never hand-listed).
 *
 *   - **Wire**: plain JSONB (`./wire-v3`), never the v2
 *     `eql_v2_encrypted` composite literal.
 *   - **Data type**: each descriptor names its concrete
 *     `public.eql_v3_*` domain (`../extension-metadata/data-types`).
 *   - **Traits**: derived per-domain from the catalog's query
 *     capabilities via `v3TraitsForCapabilities` — the capability set is
 *     intrinsic to the domain, not a per-column authoring option.
 *
 * Params shape matches the static `typeParams` block that v3 authoring
 * emits (`contract-authoring.ts`): `{ castAs, capabilities }`. The codec
 * runtime is stateless across params (`toWire` reads ciphertext from the
 * handle; `fromWire` constructs the per-castAs envelope), so the factory
 * returns one shared codec per domain, mirroring pgvector.
 */

import type { SqlCodecCallContext } from '@prisma/orm-family-sql/relational-core/ast'
import {
  type AnyCodecDescriptor,
  CodecImpl,
  type CodecTrait,
  type DataTypeValue,
} from '@prisma/orm-framework/components/codec'
import { runtimeError } from '@prisma/orm-framework/components/runtime'
import type { EncryptedEnvelopeBase } from '../execution/envelope-base'
import { EncryptedBigInt } from '../execution/envelope-bigint'
import { EncryptedBoolean } from '../execution/envelope-boolean'
import { EncryptedDate } from '../execution/envelope-date'
import { EncryptedJson } from '../execution/envelope-json'
import { EncryptedString } from '../execution/envelope-string'
import { isBulkEncryptMiddlewareRegistered } from '../execution/middleware-registry'
import type { CipherstashSdk } from '../execution/sdk'
import {
  CipherstashV3CodecDescriptor,
  type CipherstashV3CodecParams,
  cipherstashV3ParamsSchema,
} from '../extension-metadata/codec-descriptor'
import { isCipherstashV3CodecId } from '../extension-metadata/constants-v3'
import { v3DataTypeForCodecId } from '../extension-metadata/data-types'
import { V3_DOMAIN_META_BY_CODEC_ID, type V3CastAs } from './catalog'
import { EncryptedNumber } from './envelope-number'
import { v3FromDriver, v3ToDriver } from './wire-v3'

export { type CipherstashV3CodecParams, cipherstashV3ParamsSchema }

type FromInternal = (args: {
  readonly ciphertext: unknown
  readonly table: string
  readonly column: string
  readonly sdk: CipherstashSdk
}) => EncryptedEnvelopeBase<unknown>

/**
 * Map a domain's `castAs` to its envelope `fromInternal` factory. Total
 * over `V3CastAs` — a new castAs kind fails to compile here. The
 * `date`/`timestamp` pair shares `EncryptedDate`; `json` reuses the
 * version-neutral `EncryptedJson` envelope class.
 */
function fromInternalForCastAs(castAs: V3CastAs): FromInternal {
  switch (castAs) {
    case 'string':
      return EncryptedString.fromInternal
    case 'number':
      return EncryptedNumber.fromInternal
    case 'bigint':
      return EncryptedBigInt.fromInternal
    case 'date':
    case 'timestamp':
      return EncryptedDate.fromInternal
    case 'boolean':
      return EncryptedBoolean.fromInternal
    case 'json':
      return EncryptedJson.fromInternal
  }
}

/**
 * The `(table, column)` routing key an EQL v3 payload carries in its own
 * `i` identifier (wire shape `{"t": "...", "c": "..."}`) — a required key
 * on every v3 domain, enforced by each `public.eql_v3_*` domain CHECK.
 *
 * This is the AUTHORITATIVE routing source, not a fallback for when the
 * query context is missing. ZeroKMS commits the cell's key to this
 * identifier, so a payload relocated to a different column cannot
 * decrypt — the identifier is what that guarantee is built on. Reading
 * routing from the value is therefore exactly as trustworthy as reading
 * it from the query that projected the value, and it is available on
 * paths where no column context exists at all: aggregates, computed
 * projections, and relation includes, whose JSON cells may arrive without
 * a `SqlColumnRef`.
 *
 * Returns `undefined` for a payload that carries no usable identifier —
 * a malformed or non-v3 document — so callers can fall back or raise a
 * diagnostic of their own.
 */
function routingKeyFromPayload(
  payload: unknown,
): { readonly table: string; readonly column: string } | undefined {
  if (typeof payload !== 'object' || payload === null) {
    return undefined
  }
  const identifier = (payload as { readonly i?: unknown }).i
  if (typeof identifier !== 'object' || identifier === null) {
    return undefined
  }
  const { t, c } = identifier as {
    readonly t?: unknown
    readonly c?: unknown
  }
  if (typeof t !== 'string' || typeof c !== 'string' || !t || !c) {
    return undefined
  }
  return { table: t, column: c }
}

export class CipherstashV3CellCodec<
  E extends EncryptedEnvelopeBase<unknown>,
> extends CodecImpl<string, readonly CodecTrait[], unknown, E> {
  readonly #sdk: CipherstashSdk
  readonly #fromInternal: FromInternal
  // Distinct `payload-identifier → projected-column` mismatches already
  // warned about, so the routing-disagreement diagnostic fires once per
  // distinct mismatch rather than once per decoded cell (see `decode`).
  readonly #warnedRoutingDisagreements = new Set<string>()

  constructor(
    descriptor: AnyCodecDescriptor,
    sdk: CipherstashSdk,
    fromInternal: FromInternal,
  ) {
    super(descriptor, v3DataTypeForCodecId(descriptor.codecId))
    this.#sdk = sdk
    this.#fromInternal = fromInternal
  }

  async toWire(value: E, _ctx: SqlCodecCallContext): Promise<unknown> {
    // The v3 bulk-encrypt middleware runs in `beforeEncode`, before the
    // runtime encodes anything, and has already replaced the param with the
    // JSONB text: pass a pre-serialised string through. An envelope that
    // still carries its ciphertext (decoded from a `SELECT`, or encrypted by
    // an earlier statement) is serialised from that.
    if (typeof value === 'string') {
      return value
    }
    if (value === null || value === undefined) {
      return value
    }
    const handle = value.expose()
    if (handle.ciphertext !== undefined) {
      return v3ToDriver(handle.ciphertext)
    }
    // An envelope with no ciphertext has no wire form, and nothing runs
    // after this to give it one. Returning it would hand the driver the
    // envelope's opaque `toJSON` placeholder: Postgres refuses that with a
    // domain error that names neither the cause nor the fix, and a content
    // hash taken over it would be the same for every plaintext. So throw
    // here, and say which of the two causes it is.
    const details = {
      codecId: this.descriptor.codecId,
      envelopeRouting: { table: handle.table, column: handle.column },
    }
    if (!isBulkEncryptMiddlewareRegistered(this.#sdk)) {
      throw runtimeError(
        'RUNTIME.ENCODE_FAILED',
        `cipherstash ${this.descriptor.codecId}: encrypted column value has not been encrypted, ` +
          'and no `bulkEncryptMiddlewareV3(sdk)` has been registered with this SDK. ' +
          'Wire it up alongside the extension descriptor:\n\n' +
          '  postgres({\n' +
          '    contract,\n' +
          '    extensions: [createCipherstashV3RuntimeDescriptor({ sdk })],\n' +
          '    middleware:  [bulkEncryptMiddlewareV3(sdk)],\n' +
          '  });\n\n' +
          'Both must close over the SAME `sdk` reference. See the @cipherstash/stack-prisma README for the full wiring example.',
        {
          ...details,
          reason: 'cipherstash-bulk-encrypt-middleware-not-registered',
        },
      )
    }
    throw runtimeError(
      'RUNTIME.ENCODE_FAILED',
      `cipherstash ${this.descriptor.codecId}: encrypted column value has not been encrypted. ` +
        'The bulk-encrypt middleware for this SDK exists but did not run for this statement. ' +
        'Pass it to the runtime that sends the statement:\n\n' +
        '  const cipherstash = await cipherstashFromStack({ contractJson });\n' +
        '  postgres({\n' +
        '    contract,\n' +
        '    extensions: cipherstash.extensions,\n' +
        '    middleware: cipherstash.middleware,\n' +
        '  });\n\n' +
        'A statement encoded without its middleware fails the same way. ' +
        "Prisma's `planContentHash(plan)` is one: it encodes without `beforeEncode`, " +
        'so a plan holding a value that is not encrypted yet has no content hash.',
      {
        ...details,
        reason: 'cipherstash-bulk-encrypt-middleware-did-not-run',
      },
    )
  }

  /**
   * Build the read-side envelope from a cell: the JSONB value of an
   * ordinary row, or the payload document of a relation `include()`, which
   * arrives already parsed inside the parent's JSON and possibly with no
   * `SqlColumnRef` attached. The payload's own `i` identifier routes both.
   */
  async fromWire(wire: unknown, ctx: SqlCodecCallContext): Promise<E> {
    const payload = v3FromDriver(wire as string | object | null | undefined)
    // The payload's own `i` identifier is authoritative (see
    // `routingKeyFromPayload`). `ctx.column` remains as a fallback for a
    // document carrying no usable identifier — a NULL cell, or a
    // non-v3/malformed value the domain CHECK would have rejected on the
    // way in — so a well-routed query still decodes such a cell exactly
    // as it did before.
    const fromPayload = routingKeyFromPayload(payload)
    const fromContext = ctx.column
      ? { table: ctx.column.table, column: ctx.column.name }
      : undefined

    // Diagnostic, not a behaviour change. Routing by the payload identifier
    // (below) is correct — ZeroKMS commits the cell key to it — but when the
    // projected column disagrees, that is the signature of a value sitting in
    // a column it was not encrypted for. Column-first routing used to surface
    // that as a decrypt failure; identifier-first routing decrypts it by its
    // true identity, so re-surface the lost signal. It WARNS rather than
    // throws (and only once per distinct mismatch, off the hot path) because
    // the same disagreement is the expected, benign shape of an
    // un-re-encrypted column rename — the payload keeps its original `i`.
    if (
      fromPayload &&
      fromContext &&
      (fromPayload.table !== fromContext.table ||
        fromPayload.column !== fromContext.column)
    ) {
      this.#warnRoutingDisagreement(fromPayload, fromContext)
    }

    const routing = fromPayload ?? fromContext
    if (!routing) {
      throw runtimeError(
        'RUNTIME.DECODE_FAILED',
        `cipherstash ${this.descriptor.codecId}: decode could not determine the (table, column) routing key. ` +
          'The cell carries no EQL `i` identifier (so it is not a well-formed v3 payload), and the SQL runtime ' +
          'supplied no projected-column context — the cell came from an aggregate, computed expression, or other ' +
          'unrouted source. cipherstash codecs need a stable routing key for envelope construction and bulk-decrypt ' +
          'grouping; project the underlying encrypted column directly instead of through an aggregate.',
        {
          codecId: this.descriptor.codecId,
          reason: 'cipherstash-v3-decode-routing-key-unresolvable',
        },
      )
    }
    // The per-domain `fromInternal` returns the base type; each codec is
    // constructed with the factory matching its domain's castAs, so the
    // narrow to `E` holds by construction.
    return this.#fromInternal({
      ciphertext: payload,
      table: routing.table,
      column: routing.column,
      sdk: this.#sdk,
    }) as E
  }

  /**
   * Warn — once per distinct mismatch — that a decoded cell's EQL identifier
   * names a different `(table, column)` than the column the query projected.
   * Logs schema identifiers only (never plaintext or ciphertext). Mirrors the
   * once-per-process `console.warn` diagnostic pattern used elsewhere in the
   * stack (e.g. the deprecated-strategy warning in `@cipherstash/stack`).
   */
  #warnRoutingDisagreement(
    fromPayload: { readonly table: string; readonly column: string },
    fromContext: { readonly table: string; readonly column: string },
  ): void {
    const key = `${fromPayload.table}.${fromPayload.column}->${fromContext.table}.${fromContext.column}`
    if (this.#warnedRoutingDisagreements.has(key)) return
    this.#warnedRoutingDisagreements.add(key)
    console.warn(
      `[cipherstash] ${this.descriptor.codecId}: decoded a value whose EQL identifier ` +
        `(${fromPayload.table}.${fromPayload.column}) differs from the projected column ` +
        `(${fromContext.table}.${fromContext.column}). Routing by the identifier, which is ` +
        'authoritative (ZeroKMS commits the cell key to it). This is expected after an ' +
        'un-re-encrypted column rename; if you did not rename, it can indicate a value stored ' +
        'in the wrong column. Warned once per distinct mismatch.',
    )
  }

  /**
   * The framework asks for this to store a value in a contract: a literal
   * default or an enum member. An encrypted column can have neither, so the
   * data type refuses every value. The envelope is deliberately not passed
   * on, so neither its plaintext nor its ciphertext can reach an error.
   */
  toDataTypeValue(_value: E): DataTypeValue {
    return this.dataTypeValueOf(null)
  }

  /** Unreachable while the data type refuses every stored value: no
   * `DataTypeValue` of this type can be constructed. */
  fromDataTypeValue(_value: DataTypeValue): E {
    throw runtimeError(
      'RUNTIME.DECODE_FAILED',
      `cipherstash ${this.descriptor.codecId}: a contract cannot store a value for an encrypted column.`,
      { codecId: this.descriptor.codecId },
    )
  }
}

/**
 * One runtime descriptor per catalog domain (all 40, including the
 * authoring-unexposed `*_ord_ore` variants — the codec layer must decode
 * whatever the catalog can name), closed over `sdk` so multi-tenant
 * deployments can compose multiple cipherstash extensions side-by-side
 * without cross-talk.
 */
export function createV3CodecDescriptors(
  sdk: CipherstashSdk,
): ReadonlyArray<CipherstashV3CodecDescriptor> {
  return [...V3_DOMAIN_META_BY_CODEC_ID.entries()].map(([codecId, meta]) => {
    // The catalog and the pinned codec-id union are compile-time-locked
    // to each other (see constants-v3.ts); a mismatch here means the
    // derivation itself drifted — fail loudly.
    if (!isCipherstashV3CodecId(codecId)) {
      throw new Error(
        `cipherstash v3 codec: catalog produced unpinned codec id "${codecId}" — update CIPHERSTASH_V3_CODEC_IDS.`,
      )
    }
    return new CipherstashV3CodecDescriptor(
      codecId,
      meta,
      (descriptor) =>
        new CipherstashV3CellCodec<EncryptedEnvelopeBase<unknown>>(
          descriptor,
          sdk,
          fromInternalForCastAs(meta.castAs),
        ),
    )
  })
}
