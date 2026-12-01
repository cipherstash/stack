// A spike, not for merging. A query can be far larger than one term. The
// similarity search plan sizes an image query at 1,024 bands of 128 probes:
// 131,072 tokens of 8 bytes. This test reads a query of that size in two
// forms, to measure what the visitor costs. The trees are built by hand:
// nothing in Stack Encrypt produces them yet.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  bytesOf,
  decode,
  type MapAccess,
  Refuse,
  type SeqAccess,
  term,
  unsupported,
  type Visitor,
} from './transcode.ts'

const BANDS = 1024
const PROBES = 128

function u32(n: number): number[] {
  return [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]
}

// Form 1: { sim: [ [token, ...] for each band ] }, each token its own node.
function nested(): Uint8Array {
  const out: number[] = [0x04, ...u32(1), ...u32(3), 0x73, 0x69, 0x6d, 0x03, ...u32(BANDS)]
  for (let band = 0; band < BANDS; band++) {
    out.push(0x03, ...u32(PROBES))
    for (let probe = 0; probe < PROBES; probe++) {
      out.push(0x05, 0x0b, ...u32(8), band & 0xff, band >> 8, probe, 0, 0, 0, 0, 0)
    }
  }
  return Uint8Array.from(out)
}

// Form 2: { sim: one byte string of every token }, bands implied by order.
function packed(): Uint8Array {
  const tokens = BANDS * PROBES * 8
  const out = new Uint8Array(4 + 1 + 4 + 3 + 1 + 1 + 4 + tokens)
  out.set([0x04, ...u32(1), ...u32(3), 0x73, 0x69, 0x6d, 0x05, 0x0b, ...u32(tokens)])
  return out
}

/** A similarity query as a binding might hold it: the tokens of each band. */
interface SimilarityQuery {
  bands: BigUint64Array[]
}

class Band extends Refuse<BigUint64Array> {
  override sequence(seq: SeqAccess): BigUint64Array {
    const out = new BigUint64Array(seq.remaining)
    for (let i = 0; seq.remaining > 0; i++) {
      const token = seq.next(term)
      out[i] = new DataView(token.buffer, token.byteOffset, 8).getBigUint64(0, true)
    }
    return out
  }
}

class Bands extends Refuse<BigUint64Array[]> {
  override sequence(seq: SeqAccess): BigUint64Array[] {
    const out: BigUint64Array[] = []
    while (seq.remaining > 0) out.push(seq.next(new Band()))
    return out
  }
  // The packed form: one view over the bytes, cut into bands. No copy of
  // a token is made.
  override passthrough(frame: Uint8Array): BigUint64Array[] {
    const bytes = bytesOf(frame).slice()
    const all = new BigUint64Array(bytes.buffer, 0, bytes.length / 8)
    const out: BigUint64Array[] = []
    for (let at = 0; at < all.length; at += PROBES) out.push(all.subarray(at, at + PROBES))
    return out
  }
}

class Similarity extends Refuse<SimilarityQuery> {
  override map(entries: MapAccess): SimilarityQuery {
    if (entries.nextKey() !== 'sim') return unsupported()
    return { bands: entries.nextValue(new Bands()) }
  }
}

const similarity: Visitor<SimilarityQuery> = new Similarity()

function timed(tree: Uint8Array): { ms: number; query: SimilarityQuery } {
  let best = Number.POSITIVE_INFINITY
  let query: SimilarityQuery = { bands: [] }
  for (let run = 0; run < 5; run++) {
    const start = performance.now()
    const decoded = decode(tree, similarity)
    best = Math.min(best, performance.now() - start)
    assert.ok(decoded.ok)
    query = decoded.value
  }
  return { ms: best, query }
}

test('a query of 131,072 tokens is read by a visitor in both forms', () => {
  const asNodes = nested()
  const asBytes = packed()
  const fromNodes = timed(asNodes)
  const fromBytes = timed(asBytes)
  for (const { query } of [fromNodes, fromBytes]) {
    assert.equal(query.bands.length, BANDS)
    assert.equal(query.bands[0]?.length, PROBES)
  }
  // The second band's fourth token is the bytes written for it.
  assert.equal(fromNodes.query.bands[1]?.[3], 0x030001n)
  console.log(
    `one node for each token: ${asNodes.length} bytes, ${fromNodes.ms.toFixed(1)} ms; ` +
      `one byte string: ${asBytes.length} bytes, ${fromBytes.ms.toFixed(1)} ms`,
  )
})
