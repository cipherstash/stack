/**
 * The ciphertext tree reader and encoder, against the shared corpus and
 * against random trees and random bytes.
 */
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { describe, expect, it } from 'vitest'
import { RecipherError } from '../../src/error'
import { err, ok, type Result } from '../../src/result'
import {
  type CipherTextNode,
  DefaultVisitor,
  decodeCipherText,
  encodeCipherText,
  MALFORMED_TREE,
  MAX_DEPTH,
  type MapReader,
  READER_MISUSE,
  type SequenceReader,
  UNENCODABLE_TREE,
  UNSUPPORTED_SHAPE,
  unsupportedShape,
  type Visitor,
} from '../../src/tree'

/**
 * The package's copy of the shared corpus. A test in the repository's
 * scripts holds it to `conformance/recipher-aead/value-conformance.json`.
 */
const corpus = JSON.parse(
  readFileSync(
    new URL(
      '../../value-napi/tests/testdata/value-conformance.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  ciphertext_vectors: { name: string; transport: string }[]
  ciphertext_malformed: {
    name: string
    transport: string
    inside_passthrough?: boolean
  }[]
}

const hex = (text: string) =>
  Uint8Array.from(text.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))

type R<T> = Result<T, RecipherError>

/** Reads every node into a `CipherTextNode`. */
class TreeVisitor implements Visitor<CipherTextNode> {
  sealed(leaf: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'sealed', leaf })
  }
  emptySequence(marker: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'emptySequence', marker })
  }
  emptyMap(marker: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'emptyMap', marker })
  }
  passthrough(frame: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'passthrough', frame })
  }
  term(term: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'term', term })
  }
  label(frame: Uint8Array): R<CipherTextNode> {
    return ok({ kind: 'label', frame })
  }
  sequence(elements: SequenceReader): R<CipherTextNode> {
    const out: CipherTextNode[] = []
    for (;;) {
      const next = elements.next(this)
      if (next === undefined) {
        return ok({ kind: 'sequence', elements: out })
      }
      if (next.isErr()) {
        return err(next.error)
      }
      out.push(next.value)
    }
  }
  map(entries: MapReader): R<CipherTextNode> {
    const out: [string, CipherTextNode][] = []
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok({ kind: 'map', entries: out })
      }
      if (key.isErr()) {
        return err(key.error)
      }
      const value = entries.nextValue(this)
      if (value.isErr()) {
        return err(value.error)
      }
      out.push([key.value, value.value])
    }
  }
}

/** Takes any root and reads none of its children. */
class SkimVisitor implements Visitor<null> {
  sealed(): R<null> {
    return ok(null)
  }
  emptySequence(): R<null> {
    return ok(null)
  }
  emptyMap(): R<null> {
    return ok(null)
  }
  passthrough(): R<null> {
    return ok(null)
  }
  term(): R<null> {
    return ok(null)
  }
  label(): R<null> {
    return ok(null)
  }
  sequence(_elements: SequenceReader): R<null> {
    return ok(null)
  }
  map(_entries: MapReader): R<null> {
    return ok(null)
  }
}

/**
 * Reads the first element of each sequence and every other entry of each
 * map, the first included, and skips the rest.
 */
class HalfVisitor extends SkimVisitor {
  override sequence(elements: SequenceReader): R<null> {
    const first = elements.next(this)
    return first === undefined ? ok(null) : first
  }
  override map(entries: MapReader): R<null> {
    for (let i = 0; ; i += 1) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok(null)
      }
      if (key.isErr()) {
        return err(key.error)
      }
      if (i % 2 === 0) {
        const value = entries.nextValue(this)
        if (value.isErr()) {
          return err(value.error)
        }
      }
    }
  }
}

const tree = new TreeVisitor()
const visitors: [string, Visitor<unknown>][] = [
  ['tree', tree],
  ['skim', new SkimVisitor()],
  ['half', new HalfVisitor()],
]

function codeOf<T>(result: R<T>): string | undefined {
  return result.isErr() ? result.error.code : undefined
}

describe('the shared corpus', () => {
  for (const vector of corpus.ciphertext_vectors) {
    it(`reads ${vector.name} and writes it back as the same bytes`, () => {
      const bytes = hex(vector.transport)
      for (const [name, visitor] of visitors) {
        expect(decodeCipherText(bytes, visitor).isOk(), `${name} visitor`).toBe(
          true,
        )
      }
      const read = decodeCipherText(bytes, tree).unwrap()
      expect(encodeCipherText(read).unwrap()).toEqual(bytes)
    })

    it(`refuses ${vector.name} cut short at any byte`, () => {
      const bytes = hex(vector.transport)
      for (let end = 0; end < bytes.length; end += 1) {
        const cut = bytes.subarray(0, end)
        for (const [name, visitor] of visitors) {
          expect(
            codeOf(decodeCipherText(cut, visitor)),
            `${name} visitor, ${end} bytes`,
          ).toBe(MALFORMED_TREE)
        }
      }
    })
  }

  // Rust and Go decode a passthrough's frame and refuse these rows for a
  // fault inside the frame. This reader leaves the frame to Rust.
  const insideFrame = corpus.ciphertext_malformed.filter(
    (row) => row.inside_passthrough === true,
  )
  for (const row of corpus.ciphertext_malformed) {
    if (row.inside_passthrough === true) {
      continue
    }
    it(`refuses ${row.name}`, () => {
      for (const [name, visitor] of visitors) {
        expect(
          codeOf(decodeCipherText(hex(row.transport), visitor)),
          `${name} visitor`,
        ).toBe(MALFORMED_TREE)
      }
    })
  }

  it('marks the rows whose fault is inside a passthrough frame', () => {
    expect(insideFrame.map((row) => row.name).sort()).toEqual([
      'ct-passthrough-frame-too-deep',
      'ct-passthrough-length-short-of-frame',
      'ct-passthrough-two-frames',
    ])
  })
})

describe('a visitor', () => {
  it('reads the entries it names and the reader skips the rest', () => {
    // {"a": [leaf, leaf], "c": leaf, "eq": term}
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [
        [
          'a',
          {
            kind: 'sequence',
            elements: [
              { kind: 'sealed', leaf: Uint8Array.of(1) },
              { kind: 'sealed', leaf: Uint8Array.of(2) },
            ],
          },
        ],
        ['c', { kind: 'sealed', leaf: Uint8Array.of(3) }],
        ['eq', { kind: 'term', term: Uint8Array.of(4, 5) }],
      ],
    }).unwrap()

    class Leaf extends DefaultVisitor<Uint8Array> {
      override sealed(leaf: Uint8Array) {
        return ok(leaf)
      }
    }
    class Term extends DefaultVisitor<Uint8Array> {
      override term(term: Uint8Array) {
        return ok(term)
      }
    }
    class Field extends DefaultVisitor<[Uint8Array?, Uint8Array?]> {
      override map(entries: MapReader) {
        const out: [Uint8Array?, Uint8Array?] = []
        for (;;) {
          const key = entries.nextKey()
          if (key === undefined) return ok(out)
          if (key.isErr()) return err(key.error)
          if (key.value === 'c') {
            const leaf = entries.nextValue(new Leaf())
            if (leaf.isErr()) return err(leaf.error)
            out[0] = leaf.value
          } else if (key.value === 'eq') {
            const term = entries.nextValue(new Term())
            if (term.isErr()) return err(term.error)
            out[1] = term.value
          }
        }
      }
    }
    const [leaf, term] = decodeCipherText(bytes, new Field()).unwrap()
    expect(leaf).toEqual(Uint8Array.of(3))
    expect(term).toEqual(Uint8Array.of(4, 5))
  })

  it('finds a fault in a skipped entry before any visitor runs', () => {
    // {"a": leaf, "z": term}, with the term cut short.
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [
        ['a', { kind: 'sealed', leaf: Uint8Array.of(1) }],
        ['z', { kind: 'term', term: Uint8Array.of(2, 3) }],
      ],
    }).unwrap()
    let calls = 0
    class Counting extends DefaultVisitor<null> {
      override map() {
        calls += 1
        return ok(null)
      }
    }
    const out = decodeCipherText(
      bytes.subarray(0, bytes.length - 1),
      new Counting(),
    )
    expect(codeOf(out)).toBe(MALFORMED_TREE)
    expect(calls).toBe(0)
  })

  it('gets copies of the bytes from a Node Buffer, which it may keep', () => {
    const written = encodeCipherText({
      kind: 'sequence',
      elements: [
        { kind: 'sealed', leaf: Uint8Array.of(1, 2) },
        { kind: 'term', term: Uint8Array.of(3, 4) },
        { kind: 'passthrough', frame: Uint8Array.of(5, 6) },
        { kind: 'emptySequence', marker: Uint8Array.of(7) },
        { kind: 'emptyMap', marker: Uint8Array.of(8) },
        { kind: 'label', frame: Uint8Array.of(9, 10) },
      ],
    }).unwrap()
    const input = Buffer.from(written)
    const read = decodeCipherText(input, tree)
    input.fill(0)
    const node = read.unwrap()
    expect(node.kind).toBe('sequence')
    if (node.kind !== 'sequence') return
    const kept = node.elements.map((element) => {
      switch (element.kind) {
        case 'sealed':
          return element.leaf
        case 'term':
          return element.term
        case 'passthrough':
        case 'label':
          return element.frame
        case 'emptySequence':
        case 'emptyMap':
          return element.marker
        default:
          return new Uint8Array()
      }
    })
    expect(kept.map((bytes) => Array.from(bytes))).toEqual([
      [1, 2],
      [3, 4],
      [5, 6],
      [7],
      [8],
      [9, 10],
    ])
    for (const bytes of kept) {
      expect(Buffer.isBuffer(bytes)).toBe(false)
      expect(bytes.buffer).not.toBe(input.buffer)
    }
  })

  it('gets copies of the bytes, which it may keep', () => {
    const bytes = encodeCipherText({
      kind: 'sealed',
      leaf: Uint8Array.of(7, 8),
    }).unwrap()
    const leaf = decodeCipherText(bytes, tree).unwrap()
    bytes.fill(0)
    expect(leaf).toEqual({ kind: 'sealed', leaf: Uint8Array.of(7, 8) })
  })

  it('reads and writes bytes made in another JavaScript environment', () => {
    const written = encodeCipherText({
      kind: 'sealed',
      leaf: Uint8Array.of(7, 8),
    }).unwrap()
    // `vm` makes a context with its own globals, so its Uint8Array is not
    // this one's, and `instanceof Uint8Array` is false for its bytes.
    const foreign: Uint8Array = runInNewContext('new Uint8Array(bytes)', {
      bytes: Array.from(written),
    })
    expect(foreign instanceof Uint8Array).toBe(false)
    const node = decodeCipherText(foreign, tree).unwrap()
    expect(node.kind === 'sealed' && Array.from(node.leaf)).toEqual([7, 8])
    const leaf: Uint8Array = runInNewContext('new Uint8Array([7, 8])')
    expect(encodeCipherText({ kind: 'sealed', leaf }).unwrap()).toEqual(written)
  })
})

describe('a label node', () => {
  it('is the kind 0x09, a length, and the frame of its value', () => {
    const bytes = encodeCipherText({
      kind: 'label',
      frame: Uint8Array.of(0),
    }).unwrap()
    expect([...bytes]).toEqual([0x09, 1, 0, 0, 0, 0])
  })

  it('reaches a visitor that has a label method, as an entry of a map', () => {
    class Path extends DefaultVisitor<Uint8Array | undefined> {
      override map(entries: MapReader): R<Uint8Array | undefined> {
        let frame: Uint8Array | undefined
        for (;;) {
          const key = entries.nextKey()
          if (key === undefined) return ok(frame)
          if (key.isErr()) return err(key.error)
          if (key.value !== 'path') continue
          const value = entries.nextValue(new Label())
          if (value.isErr()) return err(value.error)
          frame = value.value
        }
      }
    }
    class Label extends DefaultVisitor<Uint8Array> {
      override label(frame: Uint8Array): R<Uint8Array> {
        return ok(frame)
      }
    }
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [
        ['c', { kind: 'sealed', leaf: Uint8Array.of(1, 2) }],
        ['path', { kind: 'label', frame: Uint8Array.of(0) }],
      ],
    }).unwrap()
    const frame = decodeCipherText(bytes, new Path()).unwrap()
    expect([...(frame ?? [])]).toEqual([0])
  })
})

describe('DefaultVisitor', () => {
  const nodes: CipherTextNode[] = [
    { kind: 'sealed', leaf: Uint8Array.of(1) },
    { kind: 'sequence', elements: [] },
    { kind: 'map', entries: [] },
    { kind: 'emptySequence', marker: Uint8Array.of(1) },
    { kind: 'emptyMap', marker: Uint8Array.of(1) },
    { kind: 'passthrough', frame: Uint8Array.of(0) },
    { kind: 'term', term: Uint8Array.of(1) },
    { kind: 'label', frame: Uint8Array.of(0) },
  ]
  for (const node of nodes) {
    it(`refuses a ${node.kind} with a message that names no value`, () => {
      const bytes = encodeCipherText(node).unwrap()
      const out = decodeCipherText(bytes, new DefaultVisitor())
      expect(codeOf(out)).toBe(UNSUPPORTED_SHAPE)
      const error = out.err()
      expect(error).toBeInstanceOf(RecipherError)
      expect(error?.message).not.toContain(node.kind)
    })
  }
})

describe('a reader', () => {
  it('is refused outside its visitor method', () => {
    let kept: SequenceReader | undefined
    class Keeper extends DefaultVisitor<null> {
      override sequence(elements: SequenceReader) {
        kept = elements
        return ok(null)
      }
    }
    const bytes = encodeCipherText({
      kind: 'sequence',
      elements: [{ kind: 'sealed', leaf: Uint8Array.of(1) }],
    }).unwrap()
    decodeCipherText(bytes, new Keeper()).unwrap()
    const late = kept?.next(tree)
    expect(late && codeOf(late)).toBe(READER_MISUSE)
  })

  it('is refused while one of its children is being read', () => {
    let outer: MapReader | undefined
    class Intruder extends DefaultVisitor<null> {
      override sealed() {
        const used = outer?.nextKey()
        return used === undefined || used.isOk() ? ok(null) : err(used.error)
      }
    }
    class Outer extends DefaultVisitor<null> {
      override map(entries: MapReader) {
        outer = entries
        entries.nextKey()
        return entries.nextValue(new Intruder())
      }
    }
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [
        ['a', { kind: 'sealed', leaf: Uint8Array.of(1) }],
        ['b', { kind: 'sealed', leaf: Uint8Array.of(2) }],
      ],
    }).unwrap()
    expect(codeOf(decodeCipherText(bytes, new Outer()))).toBe(READER_MISUSE)
  })

  it('reads the next child from its start after a child fails', () => {
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [
        [
          'a',
          {
            kind: 'sequence',
            elements: [1, 2, 3].map((n) => ({
              kind: 'sealed' as const,
              leaf: Uint8Array.of(n),
            })),
          },
        ],
        ['b', { kind: 'term', term: Uint8Array.of(9) }],
      ],
    }).unwrap()
    class FailAfterOne extends DefaultVisitor<null> {
      override sequence(elements: SequenceReader): R<null> {
        const first = elements.next(new SkimVisitor())
        if (first?.isErr()) return first
        return err(unsupportedShape())
      }
    }
    class Term extends DefaultVisitor<Uint8Array> {
      override term(term: Uint8Array) {
        return ok(term)
      }
    }
    class CarryOn extends DefaultVisitor<Uint8Array> {
      override map(entries: MapReader): R<Uint8Array> {
        entries.nextKey()
        expect(entries.nextValue(new FailAfterOne()).isErr()).toBe(true)
        const key = entries.nextKey()
        expect(key?.ok()).toBe('b')
        return entries.nextValue(new Term())
      }
    }
    expect(decodeCipherText(bytes, new CarryOn()).unwrap()).toEqual(
      Uint8Array.of(9),
    )
  })

  it('reads the next child from its start after a child throws', () => {
    const text = (value: string) => new TextEncoder().encode(value)
    const bytes = encodeCipherText({
      kind: 'sequence',
      elements: [
        {
          kind: 'map',
          entries: [['a', { kind: 'sealed', leaf: text('INSIDE-CHILD') }]],
        },
        { kind: 'sealed', leaf: text('SECOND') },
      ],
    }).unwrap()
    class Thrower extends DefaultVisitor<null> {
      override map(entries: MapReader): R<null> {
        entries.nextKey()
        throw new Error('the visitor threw')
      }
    }
    class Leaf extends DefaultVisitor<string> {
      override sealed(leaf: Uint8Array) {
        return ok(new TextDecoder().decode(leaf))
      }
    }
    class Parent extends DefaultVisitor<string | undefined> {
      override sequence(elements: SequenceReader): R<string | undefined> {
        expect(() => elements.next(new Thrower())).toThrow('the visitor threw')
        const next = elements.next(new Leaf())
        return next === undefined ? ok(undefined) : next
      }
    }
    expect(decodeCipherText(bytes, new Parent()).unwrap()).toBe('SECOND')
  })

  it('needs a key before a value', () => {
    class ValueFirst extends DefaultVisitor<null> {
      override map(entries: MapReader) {
        return entries.nextValue(tree).map(() => null)
      }
    }
    const bytes = encodeCipherText({
      kind: 'map',
      entries: [['a', { kind: 'sealed', leaf: Uint8Array.of(1) }]],
    }).unwrap()
    expect(codeOf(decodeCipherText(bytes, new ValueFirst()))).toBe(
      READER_MISUSE,
    )
  })

  it('counts what is left', () => {
    const seen: number[] = []
    class Counting extends DefaultVisitor<null> {
      override sequence(elements: SequenceReader) {
        seen.push(elements.remaining())
        elements.next(new SkimVisitor())
        seen.push(elements.remaining())
        return ok(null)
      }
    }
    const bytes = encodeCipherText({
      kind: 'sequence',
      elements: [
        { kind: 'term', term: Uint8Array.of(1) },
        { kind: 'term', term: Uint8Array.of(2) },
      ],
    }).unwrap()
    decodeCipherText(bytes, new Counting()).unwrap()
    expect(seen).toEqual([2, 1])
  })
})

/** A sequence nested `depth` levels below the root, with a leaf at the bottom. */
function nested(depth: number): CipherTextNode {
  let node: CipherTextNode = { kind: 'sealed', leaf: Uint8Array.of(1) }
  for (let i = 0; i < depth; i += 1) {
    node = { kind: 'sequence', elements: [node] }
  }
  return node
}

describe('the depth limit', () => {
  it('takes a leaf at MAX_DEPTH and refuses one deeper', () => {
    const deepest = encodeCipherText(nested(MAX_DEPTH)).unwrap()
    for (const [, visitor] of visitors) {
      expect(decodeCipherText(deepest, visitor).isOk()).toBe(true)
    }
    expect(codeOf(encodeCipherText(nested(MAX_DEPTH + 1)))).toBe(
      UNENCODABLE_TREE,
    )
    // One more sequence around the deepest tree.
    const deeper = Uint8Array.of(0x03, 1, 0, 0, 0, ...deepest)
    for (const [name, visitor] of visitors) {
      expect(codeOf(decodeCipherText(deeper, visitor)), name).toBe(
        MALFORMED_TREE,
      )
    }
  })
})

describe('the depth limit of a passthrough', () => {
  /** A passthrough `depth` levels below the root, inside sequences. */
  const at = (depth: number) => {
    let node: CipherTextNode = { kind: 'passthrough', frame: Uint8Array.of(0) }
    for (let i = 0; i < depth; i += 1) {
      node = { kind: 'sequence', elements: [node] }
    }
    return node
  }

  it('writes a passthrough whose value is at MAX_DEPTH, and reads it back', () => {
    const bytes = encodeCipherText(at(MAX_DEPTH - 1)).unwrap()
    expect(decodeCipherText(bytes, tree).isOk()).toBe(true)
  })

  it('refuses a passthrough at MAX_DEPTH, whose value would be deeper', () => {
    expect(codeOf(encodeCipherText(at(MAX_DEPTH)))).toBe(UNENCODABLE_TREE)
    const deeper = Uint8Array.of(
      0x03,
      1,
      0,
      0,
      0,
      ...encodeCipherText(at(MAX_DEPTH - 1)).unwrap(),
    )
    expect(codeOf(decodeCipherText(deeper, tree))).toBe(MALFORMED_TREE)
  })
})

describe('the reader on a value that is not bytes', () => {
  it('returns an Err, and does not throw', () => {
    const named = { [Symbol.toStringTag]: 'Uint8Array', length: 0 }
    const view = new DataView(new ArrayBuffer(2))
    for (const bytes of [null, undefined, 7, 'ab', [0, 1], {}, named, view]) {
      expect(
        codeOf(decodeCipherText(bytes as unknown as Uint8Array, tree)),
      ).toBe(MALFORMED_TREE)
    }
  })
})

describe('the encoder', () => {
  it('refuses a repeated key, a lone surrogate and an empty frame', () => {
    const leaf: CipherTextNode = { kind: 'sealed', leaf: Uint8Array.of(1) }
    const refused: CipherTextNode[] = [
      {
        kind: 'map',
        entries: [
          ['a', leaf],
          ['a', leaf],
        ],
      },
      { kind: 'map', entries: [['\ud800', leaf]] },
      { kind: 'passthrough', frame: new Uint8Array() },
      { kind: 'label', frame: new Uint8Array() },
    ]
    for (const node of refused) {
      expect(codeOf(encodeCipherText(node))).toBe(UNENCODABLE_TREE)
    }
  })

  it('returns an Err, and does not throw, for a value that is not a tree', () => {
    const leaf: CipherTextNode = { kind: 'sealed', leaf: Uint8Array.of(1) }
    const sparse: CipherTextNode[] = [leaf]
    sparse.length = 2
    const throwing = {
      kind: 'sealed',
      get leaf(): Uint8Array {
        throw new Error('secret 42')
      },
    }
    const refused: unknown[] = [
      null,
      7,
      { kind: 'sealed' },
      { kind: 'sealed', leaf: [1, 2] },
      { kind: 'passthrough', frame: 'x' },
      { kind: 'sequence', elements: sparse },
      { kind: 'sequence', elements: 'ab' },
      { kind: 'map', entries: [['a']] },
      { kind: 'map', entries: [[1, leaf]] },
      { kind: 'map', entries: null },
      throwing,
    ]
    for (const node of refused) {
      const result = encodeCipherText(node as CipherTextNode)
      expect(codeOf(result)).toBe(UNENCODABLE_TREE)
      expect(result.isErr() && result.error.message).not.toContain('secret')
    }
  })

  it('keeps a leading byte order mark in a key', () => {
    const node: CipherTextNode = {
      kind: 'map',
      entries: [['﻿a', { kind: 'term', term: Uint8Array.of(1) }]],
    }
    const bytes = encodeCipherText(node).unwrap()
    expect(decodeCipherText(bytes, tree).unwrap()).toEqual(node)
  })
})

/**
 * A small seeded generator, so a failure names the seed that found it.
 * mulberry32.
 */
function generator(seed: number) {
  let state = seed >>> 0
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 0x1_0000_0000
  }
  const int = (below: number) => Math.floor(next() * below)
  const bytes = (most: number) =>
    Uint8Array.from({ length: int(most + 1) }, () => int(256))
  const node = (depth: number): CipherTextNode => {
    const pick = depth >= 6 ? int(6) : int(8)
    switch (pick) {
      case 0:
        return { kind: 'sealed', leaf: bytes(8) }
      case 1:
        return { kind: 'emptySequence', marker: bytes(4) }
      case 2:
        return { kind: 'emptyMap', marker: bytes(4) }
      case 3:
        return { kind: 'term', term: bytes(6) }
      case 4:
        return {
          kind: 'passthrough',
          frame: Uint8Array.of(int(256), ...bytes(3)),
        }
      case 5:
        return {
          kind: 'label',
          frame: Uint8Array.of(int(256), ...bytes(3)),
        }
      case 6:
        return {
          kind: 'sequence',
          elements: Array.from({ length: int(4) }, () => node(depth + 1)),
        }
      default: {
        const keys = new Set<string>()
        const count = int(4)
        for (let i = 0; i < count; i += 1) {
          keys.add(['a', 'b', 'c', 'eq', 'é', '日本'][int(6)] ?? 'a')
        }
        return {
          kind: 'map',
          entries: [...keys].map((key) => [key, node(depth + 1)] as const),
        }
      }
    }
  }
  return { int, bytes, node }
}

describe('random input', () => {
  it('reads each random tree back as it was written', () => {
    for (let seed = 1; seed <= 2000; seed += 1) {
      const random = generator(seed)
      const node = random.node(0)
      const bytes = encodeCipherText(node).unwrap()
      expect(decodeCipherText(bytes, tree).unwrap(), `seed ${seed}`).toEqual(
        node,
      )
      for (const [name, visitor] of visitors) {
        expect(
          decodeCipherText(bytes, visitor).isOk(),
          `seed ${seed}, ${name}`,
        ).toBe(true)
      }
    }
  })

  it('agrees across visitors on random bytes, and never throws', () => {
    for (let seed = 1; seed <= 5000; seed += 1) {
      const random = generator(seed)
      let bytes: Uint8Array
      if (seed % 2 === 0) {
        // A valid tree with one byte changed, added or removed.
        const valid = encodeCipherText(random.node(0)).unwrap()
        const at = random.int(valid.length + 1)
        const change = random.int(3)
        bytes =
          change === 0
            ? Uint8Array.from(valid, (b, i) =>
                i === at ? b ^ (1 + random.int(255)) : b,
              )
            : change === 1
              ? Uint8Array.of(
                  ...valid.subarray(0, at),
                  random.int(256),
                  ...valid.subarray(at),
                )
              : Uint8Array.of(
                  ...valid.subarray(0, at),
                  ...valid.subarray(at + 1),
                )
      } else {
        bytes = random.bytes(24)
      }
      const results = visitors.map(([, visitor]) =>
        codeOf(decodeCipherText(bytes, visitor)),
      )
      expect(new Set(results).size, `seed ${seed}`).toBe(1)
      expect([undefined, MALFORMED_TREE], `seed ${seed}`).toContain(results[0])
      const read = decodeCipherText(bytes, tree)
      if (read.isOk()) {
        expect(encodeCipherText(read.value).unwrap(), `seed ${seed}`).toEqual(
          bytes,
        )
      }
    }
  })
})
