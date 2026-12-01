// A spike, not for merging. Loads the native build for the spike's tests,
// with stand-ins for the package's `Ok`, `Err` and `RecipherError`.
import { createRequire } from 'node:module'
import type { SpikeKeyset } from './client.ts'

class Ok {
  value: unknown
  constructor(value: unknown) {
    this.value = value
  }
}
class Err {
  error: unknown
  constructor(error: unknown) {
    this.error = error
  }
}
class RecipherError {
  fields: unknown
  constructor(fields: unknown) {
    this.fields = fields
  }
}

const addon = createRequire(import.meta.url)('./recipher.node')
addon.installResult({ Ok, Err, RecipherError })

/**
 * A keyset with deterministic test keys, under the seed the Go binding's
 * hermetic tests use. The two bindings then share their keys.
 */
export async function testKeyset(): Promise<SpikeKeyset> {
  const seed = Buffer.from('encrypt round-trip tests seed v1')
  const cipher = await addon.createTesting(seed)
  if (!(cipher instanceof Ok)) throw new Error('no test cipher')
  return (cipher.value as { defaultKeyset(): SpikeKeyset }).defaultKeyset()
}
