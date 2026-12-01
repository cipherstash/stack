// A spike, not for merging. It reads the ciphertext tree that Stack Encrypt
// returns, from its transport bytes, and drives a visitor that a TypeScript
// type supplies. The TypeScript type builds itself from the tree, as a Rust
// type does through Stack Encrypt's `Reader` and `Visitor`.
//
// The deserializer holds a cursor over the bytes. It builds no tree: each
// node is handed to the visitor as it is read.

// The node kinds of the transport codec for a ciphertext tree.
const NODE_SINGLE = 0x01
const NODE_SEQ = 0x03
const NODE_MAP = 0x04
const NODE_PASSTHROUGH = 0x05
const NODE_EMPTY_SEQ = 0x06
const NODE_EMPTY_MAP = 0x07

// The tags of the transport frame for a plaintext value. A passthrough node
// holds one such frame, with no length before it, so the deserializer walks
// the frame to find where it ends.
const TAG_STRING = 0x0a
const TAG_BYTES = 0x0b
const TAG_TYPED_NULL = 0x15
const TAG_ARRAY = 0xf0
const TAG_OBJECT = 0xf1
const TAG_PLAIN = 0xf2
const TAG_ENVELOPE = 0xf3
const LOGICAL_UUID = 5

// The codec's nesting limit.
const MAX_DEPTH = 128

/**
 * Why a tree was not decoded. `malformed` is bytes that are not one tree in
 * the transport codec. `unsupported_shape` is a node the target type does
 * not store. Neither carries detail: the bytes can come from an attacker.
 */
export type TranscodeFailure = 'malformed' | 'unsupported_shape'

export type Decoded<T> =
  | { ok: true; value: T }
  | { ok: false; failure: TranscodeFailure }

// Raised inside a decode and caught by `decode`. It never leaves this file.
class Refusal extends Error {
  readonly failure: TranscodeFailure
  constructor(failure: TranscodeFailure) {
    super(failure)
    this.failure = failure
  }
}

function malformed(): never {
  throw new Refusal('malformed')
}

/** A visitor calls this for an output or a shape its type does not store. */
export function unsupported(): never {
  throw new Refusal('unsupported_shape')
}

/**
 * Builds a `T` from one node of a ciphertext tree. The deserializer calls
 * exactly one method, for the node's kind. No method authenticates what it
 * is given: a sealed leaf is checked when it is opened, and a passthrough
 * is never checked.
 */
export interface Visitor<T> {
  /** One sealed leaf, in the stored leaf encoding. */
  sealed(leaf: Uint8Array): T
  /** A sequence that has at least one element. */
  sequence(seq: SeqAccess): T
  /** A map that has at least one entry. */
  map(entries: MapAccess): T
  /** The sealed marker of an empty sequence. */
  emptySequence(marker: Uint8Array): T
  /** The sealed marker of an empty map. */
  emptyMap(marker: Uint8Array): T
  /**
   * A value stored in the clear, as its transport frame. An index term
   * crosses as a passthrough that holds the term's bytes.
   */
  passthrough(frame: Uint8Array): T
}

/**
 * Refuses every shape. A visitor extends it and writes only the methods for
 * the shapes its type stores.
 */
export class Refuse<T> implements Visitor<T> {
  sealed(_leaf: Uint8Array): T {
    return unsupported()
  }
  sequence(_seq: SeqAccess): T {
    return unsupported()
  }
  map(_entries: MapAccess): T {
    return unsupported()
  }
  emptySequence(_marker: Uint8Array): T {
    return unsupported()
  }
  emptyMap(_marker: Uint8Array): T {
    return unsupported()
  }
  passthrough(_frame: Uint8Array): T {
    return unsupported()
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true })

/** Reads ciphertext nodes from transport bytes. */
class Deserializer {
  readonly #buf: Uint8Array
  readonly #view: DataView
  #pos = 0

  constructor(buf: Uint8Array) {
    this.#buf = buf
    this.#view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  }

  get finished(): boolean {
    return this.#pos === this.#buf.length
  }

  /** Reads the next node, at `depth`, and hands it to `visitor`. */
  read<T>(visitor: Visitor<T>, depth: number): T {
    if (depth > MAX_DEPTH) malformed()
    const kind = this.#byte()
    switch (kind) {
      case NODE_SINGLE:
        return visitor.sealed(this.#chunk())
      case NODE_EMPTY_SEQ:
        return visitor.emptySequence(this.#chunk())
      case NODE_EMPTY_MAP:
        return visitor.emptyMap(this.#chunk())
      case NODE_SEQ: {
        const seq = new SeqAccess(this, this.#count(), depth)
        const out = visitor.sequence(seq)
        // What the visitor did not read is skipped, so the next node of
        // the parent starts where this one ends.
        seq.drain()
        return out
      }
      case NODE_MAP: {
        const entries = new MapAccess(this, this.#count(), depth)
        const out = visitor.map(entries)
        entries.drain()
        return out
      }
      case NODE_PASSTHROUGH: {
        const end = this.#frameEnd(this.#pos, depth + 1)
        const frame = this.#buf.slice(this.#pos, end)
        this.#pos = end
        return visitor.passthrough(frame)
      }
      default:
        return malformed()
    }
  }

  /** Passes over one node at `depth`. */
  skip(depth: number): void {
    if (depth > MAX_DEPTH) malformed()
    const kind = this.#byte()
    switch (kind) {
      case NODE_SINGLE:
      case NODE_EMPTY_SEQ:
      case NODE_EMPTY_MAP: {
        const n = this.#count()
        this.#pos += n
        return
      }
      case NODE_SEQ:
        for (let n = this.#count(); n > 0; n--) this.skip(depth + 1)
        return
      case NODE_MAP:
        for (let n = this.#count(); n > 0; n--) {
          const key = this.#count()
          this.#pos += key
          this.skip(depth + 1)
        }
        return
      case NODE_PASSTHROUGH:
        this.#pos = this.#frameEnd(this.#pos, depth + 1)
        return
      default:
        malformed()
    }
  }

  key(): string {
    const n = this.#count()
    const raw = this.#buf.subarray(this.#pos, this.#pos + n)
    this.#pos += n
    try {
      return utf8.decode(raw)
    } catch {
      return malformed()
    }
  }

  #byte(): number {
    if (this.#pos >= this.#buf.length) malformed()
    return this.#buf[this.#pos++] as number
  }

  // A `u32` count or length. It can never exceed the bytes left, because
  // every item takes at least one byte.
  #count(): number {
    if (this.#buf.length - this.#pos < 4) malformed()
    const n = this.#view.getUint32(this.#pos, true)
    this.#pos += 4
    if (n > this.#buf.length - this.#pos) malformed()
    return n
  }

  // A length and that many bytes, as a copy.
  #chunk(): Uint8Array {
    const n = this.#count()
    const out = this.#buf.slice(this.#pos, this.#pos + n)
    this.#pos += n
    return out
  }

  // The position after the one frame that starts at `pos`. It finds the
  // frame's length and checks no value: the reader of the frame checks
  // what it holds.
  #frameEnd(pos: number, depth: number): number {
    const buf = this.#buf
    if (depth > MAX_DEPTH || pos >= buf.length) malformed()
    const tag = buf[pos++] as number
    const take = (n: number): number => {
      if (n < 0 || n > buf.length - pos) malformed()
      return pos + n
    }
    const count = (): number => {
      if (buf.length - pos < 4) malformed()
      const n = this.#view.getUint32(pos, true)
      pos += 4
      if (n > buf.length - pos) malformed()
      return n
    }
    const width = fixedWidth(tag)
    if (width >= 0) return take(width)
    switch (tag) {
      case TAG_STRING:
      case TAG_BYTES:
        return take(count())
      case TAG_ARRAY:
        for (let n = count(); n > 0; n--) pos = this.#frameEnd(pos, depth + 1)
        return pos
      case TAG_OBJECT:
        for (let n = count(); n > 0; n--) {
          pos = take(count())
          pos = this.#frameEnd(pos, depth + 1)
        }
        return pos
      case TAG_PLAIN:
        return this.#frameEnd(pos, depth + 1)
      case TAG_ENVELOPE:
        // The id, the parameter, then one physical value.
        return this.#frameEnd(take(2), MAX_DEPTH)
      case TAG_TYPED_NULL: {
        // The type's header, then zeros to the width of a value of the
        // type, less the one byte the header's last tag takes.
        if (pos >= buf.length) malformed()
        const inner = buf[pos++] as number
        let nullWidth = fixedWidth(inner)
        if (inner === TAG_ENVELOPE) {
          if (buf.length - pos < 3) malformed()
          const id = buf[pos] as number
          nullWidth = id === LOGICAL_UUID ? 16 : fixedWidth(buf[pos + 2] as number)
          pos += 3
        }
        if (nullWidth < 1) malformed()
        return take(nullWidth - 1)
      }
      default:
        return malformed()
    }
  }
}

// The payload width of a fixed-width scalar tag, or -1.
function fixedWidth(tag: number): number {
  switch (tag) {
    case 0x00: // null
    case 0x01: // undefined
    case 0x02: // false
    case 0x03: // true
      return 0
    case 0x0c: // int8
    case 0x0d: // uint8
      return 1
    case 0x0e: // int16
    case 0x0f: // uint16
      return 2
    case 0x04: // int32
    case 0x06: // uint32
    case 0x08: // float32
    case 0x12: // date
      return 4
    case 0x05: // int64
    case 0x07: // uint64
    case 0x09: // float64
      return 8
    case 0x13: // timestamp
      return 12
    case 0x10: // int128
    case 0x11: // uint128
    case 0x14: // decimal
      return 16
    default:
      return -1
  }
}

/** Reads the elements of one sequence, in order. */
export class SeqAccess {
  readonly #d: Deserializer
  readonly #depth: number
  #remaining: number

  /** @internal */
  constructor(d: Deserializer, remaining: number, depth: number) {
    this.#d = d
    this.#remaining = remaining
    this.#depth = depth
  }

  /** How many elements are not yet read. */
  get remaining(): number {
    return this.#remaining
  }

  /** Reads the next element into the type `visitor` builds. */
  next<T>(visitor: Visitor<T>): T {
    if (this.#remaining === 0) malformed()
    this.#remaining--
    return this.#d.read(visitor, this.#depth + 1)
  }

  /** @internal */
  drain(): void {
    for (; this.#remaining > 0; this.#remaining--) this.#d.skip(this.#depth + 1)
  }
}

/**
 * Reads the entries of one map, in the order they were written. The caller
 * reads a key, then reads or skips that key's value.
 */
export class MapAccess {
  readonly #d: Deserializer
  readonly #depth: number
  readonly #seen = new Set<string>()
  #remaining: number
  #pending = false

  /** @internal */
  constructor(d: Deserializer, remaining: number, depth: number) {
    this.#d = d
    this.#remaining = remaining
    this.#depth = depth
  }

  /** How many entries are not yet read. */
  get remaining(): number {
    return this.#remaining
  }

  /**
   * Reads the next entry's key, or `undefined` when the map has no more
   * entries. A value not read since the last key is skipped.
   */
  nextKey(): string | undefined {
    if (this.#pending) this.skipValue()
    if (this.#remaining === 0) return undefined
    const key = this.#d.key()
    if (this.#seen.has(key)) malformed()
    this.#seen.add(key)
    this.#remaining--
    this.#pending = true
    return key
  }

  /** Reads the value of the key `nextKey` last returned. */
  nextValue<T>(visitor: Visitor<T>): T {
    if (!this.#pending) malformed()
    this.#pending = false
    return this.#d.read(visitor, this.#depth + 1)
  }

  /** Passes over the value of the key `nextKey` last returned. */
  skipValue(): void {
    if (!this.#pending) malformed()
    this.#pending = false
    this.#d.skip(this.#depth + 1)
  }

  /** @internal */
  drain(): void {
    while (this.nextKey() !== undefined) {
      // `nextKey` skips each value.
    }
  }
}

/**
 * Reads `bytes` as one tree into the type `visitor` builds. Bytes left over
 * after the tree are refused. This function does not throw.
 */
export function decode<T>(bytes: Uint8Array, visitor: Visitor<T>): Decoded<T> {
  try {
    const d = new Deserializer(bytes)
    const value = d.read(visitor, 0)
    if (!d.finished) return { ok: false, failure: 'malformed' }
    return { ok: true, value }
  } catch (error) {
    if (error instanceof Refusal) return { ok: false, failure: error.failure }
    // A `RangeError` from a read past the end of the bytes.
    return { ok: false, failure: 'malformed' }
  }
}

/** Reads a frame that holds one byte string: the form a term crosses in. */
export function bytesOf(frame: Uint8Array): Uint8Array {
  if (frame.length < 5 || frame[0] !== TAG_BYTES) unsupported()
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength)
  if (view.getUint32(1, true) !== frame.length - 5) malformed()
  return frame.subarray(5)
}

class LeafVisitor extends Refuse<Uint8Array> {
  override sealed(leaf: Uint8Array): Uint8Array {
    return leaf
  }
}

class TermVisitor extends Refuse<Uint8Array> {
  override passthrough(frame: Uint8Array): Uint8Array {
    return bytesOf(frame)
  }
}

/** Reads one sealed leaf as its stored bytes. */
export const leaf: Visitor<Uint8Array> = new LeafVisitor()

/**
 * Reads one index term as its bytes. The tree does not say which kind of
 * term it is: the output key it is stored under does.
 */
export const term: Visitor<Uint8Array> = new TermVisitor()

class SealedFieldVisitor extends Refuse<Uint8Array> {
  override map(entries: MapAccess): Uint8Array {
    let out: Uint8Array | undefined
    for (let key = entries.nextKey(); key !== undefined; key = entries.nextKey()) {
      if (key !== 'c' || out !== undefined) unsupported()
      out = entries.nextValue(leaf)
    }
    return out ?? unsupported()
  }
}

/**
 * Reads a field that stores a ciphertext and no index term: a map with the
 * one key `c`.
 */
export const sealedField: Visitor<Uint8Array> = new SealedFieldVisitor()

class SeqVisitor<T> extends Refuse<T[]> {
  readonly #element: Visitor<T>
  constructor(element: Visitor<T>) {
    super()
    this.#element = element
  }
  override sequence(seq: SeqAccess): T[] {
    const out: T[] = []
    while (seq.remaining > 0) out.push(seq.next(this.#element))
    return out
  }
}

/** Reads a sequence into an array, each element through `element`. */
export function seq<T>(element: Visitor<T>): Visitor<T[]> {
  return new SeqVisitor(element)
}

// The other direction: a tree to hand back to Stack Encrypt to decrypt.

/** One node of a tree to encode. */
export type Node =
  | { leaf: Uint8Array }
  | { seq: Node[] }
  | { map: Record<string, Node> }

const encoder = new TextEncoder()

function u32(n: number): Uint8Array {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, true)
  return out
}

function parts(node: Node, out: Uint8Array[]): void {
  if ('leaf' in node) {
    out.push(Uint8Array.of(NODE_SINGLE), u32(node.leaf.length), node.leaf)
  } else if ('seq' in node) {
    out.push(Uint8Array.of(NODE_SEQ), u32(node.seq.length))
    for (const item of node.seq) parts(item, out)
  } else {
    const keys = Object.keys(node.map).sort()
    out.push(Uint8Array.of(NODE_MAP), u32(keys.length))
    for (const key of keys) {
      const raw = encoder.encode(key)
      out.push(u32(raw.length), raw)
      parts(node.map[key] as Node, out)
    }
  }
}

/** Writes a tree of sealed leaves in the transport codec. */
export function encode(node: Node): Uint8Array {
  const chunks: Uint8Array[] = []
  parts(node, chunks)
  const out = new Uint8Array(chunks.reduce((n, chunk) => n + chunk.length, 0))
  let at = 0
  for (const chunk of chunks) {
    out.set(chunk, at)
    at += chunk.length
  }
  return out
}
