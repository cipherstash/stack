/**
 * v3 bulk-encrypt middleware.
 *
 * The middleware runs in `beforeEncode`, between lowering the plan and
 * encoding its parameters. The middleware runs for statements that return
 * rows and for statements that do not. Each param's own codec then encodes
 * the value the middleware wrote back. `CipherstashV3CellCodec.toWire`
 * returns a string unchanged.
 *
 *   - **Which params**: the middleware matches params against the closed
 *     v3 codec-id set ({@link CIPHERSTASH_V3_CODEC_ID_SET}).
 *   - **Wire format**: the middleware replaces the param slot with the
 *     plain `jsonb` text of the EQL (Encrypt Query Language) payload
 *     ({@link v3ToDriver}). Every v3 column is a Postgres domain over
 *     `jsonb`.
 *     The middleware never writes the v2 `eql_v2_encrypted` composite
 *     literal. This module must not import `encodeEqlV2EncryptedWire`.
 *   - **Query terms**: the middleware also collects query-term params. A
 *     v3 operator marks such an envelope (`markV3QueryTerm`) and binds it
 *     under `pg/text@1`, the codec that renders a bare `$N`. So the param
 *     has no v3 codec id.
 *
 *     The middleware passes the envelope itself to `sdk.bulkEncrypt` as
 *     the value, so the envelope still has its mark inside the SDK. The
 *     v3 SDK adapter (`./sdk-adapter-v3`) reads the mark. The adapter then
 *     sends the operand to the client's `encryptQuery`, never to the
 *     storage encrypt. `encryptQuery` returns a term with no ciphertext.
 *
 *     The middleware writes the resulting term back as `jsonb` text. The
 *     operator's `$N::eql_v3.query_<domain>` template expects exactly
 *     that. The one exception is `steVecSelector`. For it, protect-ffi
 *     returns a bare selector hash that SQL reads as `text`. The hash must
 *     stay bare, not become a JSON string literal with quote characters.
 *
 *     The middleware does not write a query term into the envelope's
 *     ciphertext slot, because a query term is not cell ciphertext.
 *
 * The `(table, column)` routing keys come from a walk of the plan's
 * abstract syntax tree (AST) ({@link stampRoutingKeysFromAst}). The
 * middleware calls `sdk.bulkEncrypt` once for each `(table, column)` group.
 * The middleware passes `ctx.signal` on as the same object, checks for an
 * abort before the call, and races the call against an abort.
 */

import type {
  ParamRefHandle,
  SqlParamRefMutator,
} from '@prisma/orm-family-sql/relational-core'
import type { SqlMiddleware } from '@prisma/orm-family-sql/runtime'
import { ifDefined } from '@prisma/orm-framework/utils/defined'
import {
  checkCipherstashAborted,
  raceCipherstashAbort,
} from '../execution/abort'
import {
  EncryptedEnvelopeBase,
  setHandleCiphertext,
} from '../execution/envelope-base'
import { markBulkEncryptMiddlewareRegistered } from '../execution/middleware-registry'
// Version-neutral AST routing-key stamping — reused, not the v2 encode path.
import {
  type BulkEncryptTarget,
  groupByRoutingKey,
  stampRoutingKeysFromAst,
} from '../execution/routing'
import type { CipherstashSdk } from '../execution/sdk'
import { CIPHERSTASH_V3_CODEC_ID_SET } from '../extension-metadata/constants-v3'
import { v3QueryTermTypeOf } from './query-term'
import { v3ToDriver } from './wire-v3'

/**
 * Construct the v3 bulk-encrypt middleware. The returned middleware is
 * stateless aside from the captured `sdk` reference; one instance per
 * (v3) runtime extension is the expected pattern.
 */
export function bulkEncryptMiddlewareV3(sdk: CipherstashSdk): SqlMiddleware {
  // Mark this sdk as having a middleware. `beforeEncode` below runs before
  // the codec's `toWire`. So on a statement this middleware runs for, the
  // codec only ever gets the `jsonb` text. If the codec does get an
  // unencrypted envelope, it uses the mark to choose which mistake to
  // report: no middleware for the sdk at all, or one that did not run. See
  // `../execution/middleware-registry.ts`.
  markBulkEncryptMiddlewareRegistered(sdk)
  return {
    name: 'cipherstash.bulk-encrypt-v3',
    familyId: 'sql',
    async beforeEncode(plan, ctx, params) {
      if (!params) {
        return
      }

      stampRoutingKeysFromAst(plan.ast)

      const targets = collectV3Targets(params)
      if (targets.length === 0) {
        return
      }

      const groups = groupByRoutingKey(targets)
      for (const [groupKey, group] of groups) {
        const first = group[0]
        if (!first) continue
        const routingKey = first.routingKey

        checkCipherstashAborted(ctx.signal, 'bulk-encrypt')
        const ciphertexts = await raceCipherstashAbort(
          sdk.bulkEncrypt({
            routingKey,
            values: group.map((t) => t.plaintext),
            ...ifDefined('signal', ctx.signal),
          }),
          ctx.signal,
          'bulk-encrypt',
        )

        if (ciphertexts.length !== group.length) {
          throw new Error(
            `cipherstash v3 bulk-encrypt: SDK returned ${ciphertexts.length} ciphertexts ` +
              `for routing key ${groupKey} but ${group.length} were requested.`,
          )
        }

        // Replace each ParamRef's value with the plain JSONB text the
        // pg driver can serialise directly (the envelope instance
        // itself would fail at the driver boundary). For STORAGE
        // targets the envelope's ciphertext slot is also stamped via
        // `setHandleCiphertext` and its plaintext slot retained, so
        // follow-on reuse of the same envelope skips the re-encrypt
        // round-trip. QUERY-TERM targets skip the stamp: the returned
        // value is a ciphertext-free query term, not the cell's
        // storage ciphertext.
        params.replaceValues(
          group.map((t, i) => {
            const ciphertext = ciphertexts[i]
            const queryType = v3QueryTermTypeOf(t.envelope)
            if (queryType === undefined) {
              setHandleCiphertext(t.envelope, ciphertext)
            }
            const newValue =
              queryType === 'steVecSelector'
                ? selectorHashToDriver(ciphertext)
                : v3ToDriver(ciphertext)
            return {
              ref: t.ref,
              newValue,
            }
          }),
        )
      }
    },
  }
}

/** A selector is a SQL text operand, not a JSONB query-domain value. */
function selectorHashToDriver(value: unknown): string {
  if (typeof value !== 'string') {
    throw new Error(
      `cipherstash v3 bulk-encrypt: steVecSelector must resolve to a bare string hash, got ${value === null ? 'null' : typeof value}.`,
    )
  }
  return value
}

function collectV3Targets(
  params: SqlParamRefMutator,
): BulkEncryptTarget<ParamRefHandle<string | undefined>>[] {
  const targets: BulkEncryptTarget<ParamRefHandle<string | undefined>>[] = []
  for (const entry of params.entries()) {
    const entryValue = entry.value
    if (
      entryValue instanceof EncryptedEnvelopeBase &&
      v3QueryTermTypeOf(entryValue) !== undefined
    ) {
      // v3 QUERY TERM — marked by a v3 operator at lowering time and
      // bound under `pg/text@1` (no v3 codec id, so the storage arm
      // below never sees it). The envelope itself travels through the
      // SDK seam as the "plaintext" value so the v3 SDK adapter can
      // read the mark and mint an `encryptQuery` term.
      const handle = entryValue.expose()
      if (handle.table === undefined || handle.column === undefined) {
        throw new Error(
          'cipherstash v3 bulk-encrypt: query-term envelope reached the bulk-encrypt phase without a ' +
            '(table, column) routing context. Operators stamp routing from the column-bound self ' +
            'expression; envelopes embedded in raw SQL must stamp routing context explicitly via ' +
            '`setHandleRoutingKey` before execute.',
        )
      }
      targets.push({
        ref: entry.ref,
        plaintext: entryValue,
        envelope: entryValue,
        routingKey: { table: handle.table, column: handle.column },
      })
      continue
    }
    if (
      entry.codecId === undefined ||
      !CIPHERSTASH_V3_CODEC_ID_SET.has(entry.codecId)
    )
      continue
    const value = entry.value
    if (!(value instanceof EncryptedEnvelopeBase)) continue
    const handle = value.expose()
    if (handle.plaintext === undefined) {
      throw new Error(
        'cipherstash v3 bulk-encrypt: encountered an envelope with no plaintext on the write path. ' +
          'Use the relevant `Encrypted*.from(plaintext)` factory to construct write-side envelopes.',
      )
    }
    if (handle.table === undefined || handle.column === undefined) {
      throw new Error(
        'cipherstash v3 bulk-encrypt: envelope reached the bulk-encrypt phase without a (table, column) ' +
          "routing context. The middleware's AST walk only handles `InsertAst` and `UpdateAst`; " +
          'cipherstash envelopes embedded in other plan shapes (e.g. raw SQL) must stamp routing ' +
          'context explicitly via `setHandleRoutingKey` before execute.',
      )
    }
    targets.push({
      ref: entry.ref,
      plaintext: handle.plaintext,
      envelope: value,
      routingKey: { table: handle.table, column: handle.column },
    })
  }
  return targets
}
