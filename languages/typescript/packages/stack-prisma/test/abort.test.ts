/**
 * Cipherstash cancellation umbrella.
 *
 * Pins the contract for the cipherstash-internal `RUNTIME.ABORTED`
 * envelope wrapping at every async observation point the extension
 * exposes:
 *
 *   - `decrypt`       — single-cell `EncryptedString#decrypt()` SDK call.
 *   - `decrypt-all`   — `decryptAll` walker`s `sdk.bulkDecrypt` calls.
 *
 * (The bulk-encrypt phase — the v3 middleware`s `sdk.bulkEncrypt` call —
 * is covered by `test/v3/bulk-encrypt-v3.test.ts`.)
 *
 * The codec`s `encode` / `decode` paths are deliberately NOT wrapped
 * here; both are synchronous (encode reads `handle.ciphertext`; decode
 * constructs a fresh envelope from `wire` + `ctx.column` + `sdk`). The
 * surrounding async work — the per-cell `Promise.all` race in the
 * framework`s `encodeParams` / `decodeRow` paths — already throws
 * `RUNTIME.ABORTED` with `phase: 'encode'` / `phase: 'decode'` per
 * ADR 207. The cipherstash phases below cover the async work the
 * framework cannot see (post-stream caller-driven `decrypt()` /
 * `decryptAll()` sites).
 *
 * Envelope shape contract: every cipherstash phase wrapping reuses
 * the framework`s `RUNTIME.ABORTED` envelope (`code === 'RUNTIME.ABORTED'`,
 * `category === 'RUNTIME'`, `severity === 'error'`, `details.phase`,
 * `cause`). Only the `phase` string values are cipherstash-specific —
 * the structural shape (and the `runtimeError` envelope-builder
 * behind it) come from the framework. See ADR 207 / 027.
 */

import { isRuntimeError } from '@prisma/orm-framework/components/runtime'
import { describe, expect, it } from 'vitest'
import { RUNTIME_ABORTED } from '../src/execution/abort'
import { decryptAll } from '../src/execution/decrypt-all'
import {
  EncryptedString,
  type EncryptedStringFromInternalArgs,
} from '../src/execution/envelope-string'
import type { CipherstashSdk } from '../src/execution/sdk'

interface CounterSdk extends CipherstashSdk {
  readonly bulkEncryptCalls: number
  readonly bulkDecryptCalls: number
  readonly singleDecryptCalls: number
}

/**
 * Build an SDK whose async methods never settle until the supplied
 * controller aborts (or the test forcibly resolves them). Used to
 * exercise mid-flight aborts where the wrapping must observe the
 * abort and reject the awaiting caller before the SDK promise
 * resolves — even when the SDK body itself ignores the signal.
 *
 * The default SDK behaviour (no `behaviour` arg) returns a "stuck"
 * promise that only the abort can break; `behaviour: 'instant'`
 * gives a synchronously-resolved promise so the pre-aborted-at-entry
 * tests can run without a real signal handler.
 */
function makeStuckSdk(behaviour: 'stuck' | 'instant' = 'stuck'): CounterSdk {
  let bulkEncryptCalls = 0
  let bulkDecryptCalls = 0
  let singleDecryptCalls = 0
  return {
    get bulkEncryptCalls() {
      return bulkEncryptCalls
    },
    get bulkDecryptCalls() {
      return bulkDecryptCalls
    },
    get singleDecryptCalls() {
      return singleDecryptCalls
    },
    decrypt() {
      singleDecryptCalls++
      if (behaviour === 'instant') {
        return Promise.resolve('plaintext')
      }
      return new Promise(() => undefined)
    },
    bulkEncrypt(args) {
      bulkEncryptCalls++
      if (behaviour === 'instant') {
        return Promise.resolve(args.values.map((v) => `ct:${v}`))
      }
      return new Promise(() => undefined)
    },
    bulkDecrypt(args) {
      bulkDecryptCalls++
      if (behaviour === 'instant') {
        return Promise.resolve(args.ciphertexts.map(() => 'plaintext'))
      }
      return new Promise(() => undefined)
    },
  }
}

function expectAbortedEnvelope(error: unknown, phase: string): void {
  expect(isRuntimeError(error)).toBe(true)
  if (!isRuntimeError(error)) return
  expect(error.code).toBe(RUNTIME_ABORTED)
  expect(error.category).toBe('RUNTIME')
  expect(error.severity).toBe('error')
  expect(error.details).toEqual({ phase })
}

interface MakeReadEnvelopeArgs {
  readonly plaintext: string
  readonly table: string
  readonly column: string
  readonly sdk: CipherstashSdk
}

function makeReadEnvelope(args: MakeReadEnvelopeArgs): EncryptedString {
  const fromInternalArgs: EncryptedStringFromInternalArgs = {
    ciphertext: { c: `ct:${args.plaintext}` },
    table: args.table,
    column: args.column,
    sdk: args.sdk,
  }
  return EncryptedString.fromInternal(fromInternalArgs)
}

describe('EncryptedString.decrypt — RUNTIME.ABORTED { phase: "decrypt" }', () => {
  it('pre-aborted signal short-circuits before sdk.decrypt is called', async () => {
    const sdk = makeStuckSdk('stuck')
    const envelope = makeReadEnvelope({
      plaintext: 'alice@example.com',
      table: 'user',
      column: 'email',
      sdk,
    })
    const controller = new AbortController()
    controller.abort(new Error('client gone'))

    const error = await envelope.decrypt({ signal: controller.signal }).then(
      () => {
        throw new Error('expected RUNTIME.ABORTED rejection')
      },
      (err: unknown) => err,
    )

    expectAbortedEnvelope(error, 'decrypt')
    expect(sdk.singleDecryptCalls).toBe(0)
  })

  it('mid-flight abort surfaces RUNTIME.ABORTED { phase: "decrypt" } via the race', async () => {
    const sdk = makeStuckSdk('stuck')
    const envelope = makeReadEnvelope({
      plaintext: 'alice@example.com',
      table: 'user',
      column: 'email',
      sdk,
    })
    const controller = new AbortController()
    const pending = envelope.decrypt({ signal: controller.signal })
    queueMicrotask(() => controller.abort(new Error('client gone')))

    const error = await pending.then(
      () => {
        throw new Error('expected RUNTIME.ABORTED rejection')
      },
      (err: unknown) => err,
    )

    expectAbortedEnvelope(error, 'decrypt')
    expect(sdk.singleDecryptCalls).toBe(1)
  })

  it('cached-plaintext fast path bypasses signal observation entirely (synchronous return)', async () => {
    // A write-side envelope (or a previously-decrypted read-side
    // envelope) returns its cached plaintext without consulting the
    // SDK; the abort wrapping is therefore irrelevant — even an
    // already-aborted signal must not turn the cached return into
    // a `RUNTIME.ABORTED` rejection. Pins the no-IO short-circuit.
    const envelope = EncryptedString.from('cached')
    const controller = new AbortController()
    controller.abort(new Error('client gone'))
    expect(await envelope.decrypt({ signal: controller.signal })).toBe('cached')
  })
})

describe('decryptAll — RUNTIME.ABORTED { phase: "decrypt-all" }', () => {
  it('pre-aborted signal short-circuits before sdk.bulkDecrypt is called', async () => {
    const sdk = makeStuckSdk('stuck')
    const envelope = makeReadEnvelope({
      plaintext: 'alice@example.com',
      table: 'user',
      column: 'email',
      sdk,
    })
    const controller = new AbortController()
    controller.abort(new Error('client gone'))

    const error = await decryptAll([envelope], {
      signal: controller.signal,
    }).then(
      () => {
        throw new Error('expected RUNTIME.ABORTED rejection')
      },
      (err: unknown) => err,
    )

    expectAbortedEnvelope(error, 'decrypt-all')
    expect(sdk.bulkDecryptCalls).toBe(0)
  })

  it('mid-flight abort surfaces RUNTIME.ABORTED { phase: "decrypt-all" } via the race', async () => {
    const sdk = makeStuckSdk('stuck')
    const envelope = makeReadEnvelope({
      plaintext: 'alice@example.com',
      table: 'user',
      column: 'email',
      sdk,
    })
    const controller = new AbortController()
    const pending = decryptAll([envelope], { signal: controller.signal })
    queueMicrotask(() => controller.abort(new Error('client gone')))

    const error = await pending.then(
      () => {
        throw new Error('expected RUNTIME.ABORTED rejection')
      },
      (err: unknown) => err,
    )

    expectAbortedEnvelope(error, 'decrypt-all')
    expect(sdk.bulkDecryptCalls).toBe(1)
  })

  it('no-envelope walk is a no-op even when the signal is aborted', async () => {
    // The walker pre-checks signal abort only when there is work to
    // do. A walk that finds zero envelopes returns immediately
    // without observing the signal — symmetric with `decryptAll`'s
    // documented "no SDK call when no envelopes are reachable"
    // contract.
    const controller = new AbortController()
    controller.abort(new Error('client gone'))
    await expect(
      decryptAll({}, { signal: controller.signal }),
    ).resolves.toBeUndefined()
  })
})

describe('cipherstash phase wrappings preserve cause and reuse the framework envelope', () => {
  it('the controller-supplied reason flows through `cause` for every cipherstash phase', async () => {
    // The framework`s `runtimeAborted` carries `signal.reason`
    // verbatim (per ADR 207). Cipherstash`s wrapping reuses the
    // same envelope construction, so the reason must round-trip
    // identically — codec authors / app callers reading
    // `error.cause` see the same shape regardless of which phase
    // observed the abort.
    const reason = new Error('explicit-controller-reason')
    const controller = new AbortController()
    controller.abort(reason)

    // decrypt
    {
      const sdk = makeStuckSdk('stuck')
      const envelope = makeReadEnvelope({
        plaintext: 'alice',
        table: 'user',
        column: 'email',
        sdk,
      })
      const error = await envelope.decrypt({ signal: controller.signal }).then(
        () => {
          throw new Error('expected RUNTIME.ABORTED rejection')
        },
        (err: unknown) => err,
      )
      expect((error as { cause?: unknown }).cause).toBe(reason)
    }

    // decrypt-all
    {
      const sdk = makeStuckSdk('stuck')
      const envelope = makeReadEnvelope({
        plaintext: 'alice',
        table: 'user',
        column: 'email',
        sdk,
      })
      const error = await decryptAll([envelope], {
        signal: controller.signal,
      }).then(
        () => {
          throw new Error('expected RUNTIME.ABORTED rejection')
        },
        (err: unknown) => err,
      )
      expect((error as { cause?: unknown }).cause).toBe(reason)
    }
  })
})
