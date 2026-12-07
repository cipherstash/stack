/**
 * The reader and the encoder of a ciphertext tree, in plain TypeScript.
 *
 * Stack Encrypt encrypts a record as a tree of nodes. The tree crosses
 * between Rust and TypeScript as transport bytes. `decodeCipherText` reads
 * those bytes and calls a `Visitor` for each node, and builds no tree of
 * its own. `encodeCipherText` writes a tree back as transport bytes, for a
 * decrypt call.
 *
 * Transport bytes are not a stored format. Never store them: a later
 * release can change them.
 *
 * The module uses no Node API, so the native build and the wasm build
 * share it.
 */
import { RecipherError } from './error'
import { err, ok, type Result } from './result'

/**
 * The deepest a node may be. The root is at depth 0. Each child is one level
 * below its parent. The value of a passthrough node is one level
 * below the node. Rust and Go have the same limit.
 */
export const MAX_DEPTH = 128

/** The kinds of node, as the transport bytes write them. */
const SEALED = 0x01
const SEQUENCE = 0x03
const MAP = 0x04
const PASSTHROUGH = 0x05
const EMPTY_SEQUENCE = 0x06
const EMPTY_MAP = 0x07
const TERM = 0x08
const LABEL = 0x09

/** The largest length or count the transport bytes can write. */
const MAX_U32 = 0xffff_ffff

/** The code of transport bytes that are not one well-formed tree. */
export const MALFORMED_TREE = 'recipher_js::malformed_tree'
/** The code of a node that a visitor's type does not store. */
export const UNSUPPORTED_SHAPE = 'recipher_js::unsupported_shape'
/** The code of a tree that the encoder cannot write. */
export const UNENCODABLE_TREE = 'recipher_js::unencodable_tree'
/** The code of a reader used outside the visitor method it was given to. */
export const READER_MISUSE = 'recipher_js::reader_misuse'

/**
 * The error for bytes that are not one well-formed tree. The message is
 * fixed: the bytes can come from an attacker, so the error says nothing
 * about them.
 */
function malformed(): RecipherError {
  return new RecipherError({
    code: MALFORMED_TREE,
    message: 'the bytes are not one ciphertext tree in the transport encoding',
  })
}

/**
 * The error that `DefaultVisitor` returns for every kind of node. The
 * message names no value and no kind of value.
 */
export function unsupportedShape(): RecipherError {
  return new RecipherError({
    code: UNSUPPORTED_SHAPE,
    message: 'the type does not store this shape of ciphertext node',
  })
}

function misuse(message: string): RecipherError {
  return new RecipherError({ code: READER_MISUSE, message })
}

/**
 * Builds a `T` from one node of a ciphertext tree. `decodeCipherText`
 * calls exactly one method: the method for the kind of the root node. A
 * visitor reads the children of a sequence or a map through the reader it
 * is given, with another visitor for each child.
 *
 * The eight methods are for the eight kinds of node:
 *
 * - `sealed` is one sealed leaf: one encrypted value, or a sealed null.
 * - `sequence` is a sequence of nodes.
 * - `map` is a map of named nodes.
 * - `emptySequence` is the sealed marker of an empty sequence.
 * - `emptyMap` is the sealed marker of an empty map.
 * - `passthrough` is a value that is neither encrypted nor authenticated,
 *   as the frame bytes of its value. Rust reads a frame.
 * - `term` is a search term: bytes that an index derived from a value. The
 *   map key above the term says which index.
 * - `label` is a part of a context that is safe to show, as the frame
 *   bytes of its value. The map key above the label says which label.
 *
 * No method authenticates what it is given. A sealed leaf or marker is
 * checked when it is decrypted. A passthrough or a term is never checked.
 * A label is not checked either. A value whose label was changed does not
 * decrypt.
 *
 * Extend `DefaultVisitor`, and write only the methods for the shapes the
 * type stores. `DefaultVisitor` refuses every other kind.
 *
 * The bytes a method is given are copies. The visitor may keep them.
 */
export interface Visitor<T> {
  sealed(leaf: Uint8Array): Result<T, RecipherError>
  sequence(elements: SequenceReader): Result<T, RecipherError>
  map(entries: MapReader): Result<T, RecipherError>
  emptySequence(marker: Uint8Array): Result<T, RecipherError>
  emptyMap(marker: Uint8Array): Result<T, RecipherError>
  passthrough(frame: Uint8Array): Result<T, RecipherError>
  term(term: Uint8Array): Result<T, RecipherError>
  label(frame: Uint8Array): Result<T, RecipherError>
}

/**
 * A visitor that refuses every kind of node with the code
 * `recipher_js::unsupported_shape`. A type's visitor extends it:
 *
 * ```ts
 * class LeafOnly extends DefaultVisitor<Uint8Array> {
 *   override sealed(leaf: Uint8Array) {
 *     return ok(leaf)
 *   }
 * }
 * ```
 */
export class DefaultVisitor<T> implements Visitor<T> {
  sealed(_leaf: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  sequence(_elements: SequenceReader): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  map(_entries: MapReader): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  emptySequence(_marker: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  emptyMap(_marker: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  passthrough(_frame: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  term(_term: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
  label(_frame: Uint8Array): Result<T, RecipherError> {
    return err(unsupportedShape())
  }
}

/** A failure inside the reader. It never leaves this module. */
class Malformed {}

/**
 * A map key's bytes as text. `fatal` refuses bytes that are not UTF-8.
 * `ignoreBOM` keeps a leading byte order mark as part of the key, as Rust
 * and Go keep it.
 */
const KEYS = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/**
 * The position of one `decodeCipherText` call in its bytes, and the reader
 * whose visitor method is running. Only that reader may move the position.
 */
class Cursor {
  pos = 0
  active: SequenceReader | MapReader | undefined = undefined

  constructor(readonly bytes: Uint8Array) {}

  byte(): number {
    const b = this.bytes[this.pos]
    if (b === undefined) {
      throw new Malformed()
    }
    this.pos += 1
    return b
  }

  /**
   * A `u32` count or length. It cannot be more than the bytes left,
   * because each item takes at least one byte.
   */
  count(): number {
    if (this.bytes.length - this.pos < 4) {
      throw new Malformed()
    }
    const b = this.bytes
    const p = this.pos
    const n =
      ((b[p] ?? 0) | ((b[p + 1] ?? 0) << 8) | ((b[p + 2] ?? 0) << 16)) +
      (b[p + 3] ?? 0) * 0x100_0000
    this.pos += 4
    if (n > this.bytes.length - this.pos) {
      throw new Malformed()
    }
    return n
  }

  /**
   * A length and that many bytes, as a view of the input. Use `copy` for
   * bytes a visitor is given.
   */
  chunk(): Uint8Array {
    const n = this.count()
    const out = this.bytes.subarray(this.pos, this.pos + n)
    this.pos += n
    return out
  }

  /**
   * A length and that many bytes, in a buffer of their own. A Node
   * `Buffer`'s `slice` returns a view of the same memory. The `Uint8Array`
   * constructor always copies, so the copy is made with it. The caller may
   * then wipe or reuse its input.
   */
  copy(): Uint8Array {
    return new Uint8Array(this.chunk())
  }

  key(): string {
    try {
      return KEYS.decode(this.chunk())
    } catch (e) {
      if (e instanceof Malformed) {
        throw e
      }
      throw new Malformed()
    }
  }
}

/**
 * Reads one node at `depth`, checks it, and keeps nothing. A passthrough's
 * frame is checked for its length and its depth only. Rust checks the
 * frame itself when it reads the value.
 */
function skip(c: Cursor, depth: number): void {
  if (depth > MAX_DEPTH) {
    throw new Malformed()
  }
  const kind = c.byte()
  switch (kind) {
    case SEALED:
    case EMPTY_SEQUENCE:
    case EMPTY_MAP:
    case TERM:
      c.chunk()
      return
    case PASSTHROUGH:
    case LABEL:
      // A label's value is a frame, checked as a passthrough's is.
      passthroughFrame(c, depth)
      return
    case SEQUENCE: {
      const n = c.count()
      for (let i = 0; i < n; i += 1) {
        skip(c, depth + 1)
      }
      return
    }
    case MAP: {
      const n = c.count()
      const seen = new Set<string>()
      for (let i = 0; i < n; i += 1) {
        const key = c.key()
        if (seen.has(key)) {
          throw new Malformed()
        }
        seen.add(key)
        skip(c, depth + 1)
      }
      return
    }
    default:
      // An unknown kind. 0x02 is not a kind either.
      throw new Malformed()
  }
}

/**
 * The frame of a passthrough node at `depth`. The frame's value is one
 * level below the node, and a frame has at least one byte.
 */
function passthroughFrame(c: Cursor, depth: number): Uint8Array {
  const frame = c.chunk()
  if (depth + 1 > MAX_DEPTH || frame.length === 0) {
    throw new Malformed()
  }
  return frame
}

/**
 * Reads `bytes` as the transport bytes of one ciphertext tree, and calls
 * `visitor` for the root node. Returns what the visitor returns.
 *
 * The bytes can come from an attacker. The reader checks the whole tree
 * before it calls the visitor. It returns an `Err` with the code
 * `recipher_js::malformed_tree` for each of these:
 *
 * - a truncated tree;
 * - a repeated map key, or a map key that is not UTF-8;
 * - a tree nested deeper than `MAX_DEPTH`;
 * - an unknown kind of node;
 * - a passthrough or a label with an empty frame, or with its value
 *   deeper than `MAX_DEPTH`;
 * - bytes left after the tree;
 * - `bytes` that is not a `Uint8Array`.
 *
 * So the visitor never sees part of a malformed tree. The reader does not
 * decode the frame of a passthrough or of a label. Rust decodes it, and
 * refuses a frame that is not one value.
 *
 * The reader never throws. A visitor that throws is not caught.
 */
export function decodeCipherText<T>(
  bytes: Uint8Array,
  visitor: Visitor<T>,
): Result<T, RecipherError> {
  if (!isUint8Array(bytes)) {
    return err(malformed())
  }
  try {
    const check = new Cursor(bytes)
    skip(check, 0)
    if (check.pos !== bytes.length) {
      return err(malformed())
    }
  } catch {
    // No visitor runs in the check, so anything it throws is a fault in
    // the bytes.
    return err(malformed())
  }
  return visit(new Cursor(bytes), 0, visitor)
}

/**
 * Reads one node at `depth` and calls the visitor for it. The bytes were
 * checked first, so the cursor does not fail here. A failure would still
 * be an `Err`, never an exception.
 */
function visit<T>(
  c: Cursor,
  depth: number,
  visitor: Visitor<T>,
): Result<T, RecipherError> {
  let kind: number
  try {
    kind = c.byte()
  } catch {
    return err(malformed())
  }
  try {
    switch (kind) {
      case SEALED:
        return visitor.sealed(c.copy())
      case EMPTY_SEQUENCE:
        return visitor.emptySequence(c.copy())
      case EMPTY_MAP:
        return visitor.emptyMap(c.copy())
      case TERM:
        return visitor.term(c.copy())
      case PASSTHROUGH:
        return visitor.passthrough(new Uint8Array(passthroughFrame(c, depth)))
      case LABEL:
        return visitor.label(new Uint8Array(passthroughFrame(c, depth)))
      case SEQUENCE:
        return visitSequence(c, depth, visitor, c.count())
      case MAP:
        return visitMap(c, depth, visitor, c.count())
      default:
        return err(malformed())
    }
  } catch (e) {
    if (e instanceof Malformed) {
      return err(malformed())
    }
    throw e
  }
}

function visitSequence<T>(
  c: Cursor,
  depth: number,
  visitor: Visitor<T>,
  count: number,
): Result<T, RecipherError> {
  const reader = new SequenceReader(c, depth, count)
  const outer = c.active
  c.active = reader
  try {
    const out = visitor.sequence(reader)
    if (out.isOk()) {
      // Skip the elements the visitor did not read, so the next node
      // starts where this one ends.
      for (; reader.left > 0; reader.left -= 1) {
        skip(c, depth + 1)
      }
    }
    return out
  } finally {
    c.active = outer
  }
}

function visitMap<T>(
  c: Cursor,
  depth: number,
  visitor: Visitor<T>,
  count: number,
): Result<T, RecipherError> {
  const reader = new MapReader(c, depth, count)
  const outer = c.active
  c.active = reader
  try {
    const out = visitor.map(reader)
    if (out.isOk()) {
      const rest = reader.skipRest()
      if (rest.isErr()) {
        return err(rest.error)
      }
    }
    return out
  } finally {
    c.active = outer
  }
}

/**
 * Reads one child of the container whose reader is active. No reader is
 * active while the child is read, so a visitor of the child cannot move
 * its parent's reader. When the child's visitor fails, the reader moves to
 * the end of the child. A parent visitor that goes on reading then reads
 * its next child from where that child starts. The same holds when the
 * child's visitor throws.
 */
function child<T>(
  c: Cursor,
  depth: number,
  visitor: Visitor<T>,
): Result<T, RecipherError> {
  const outer = c.active
  const start = c.pos
  c.active = undefined
  try {
    const out = visit(c, depth, visitor)
    if (out.isErr()) {
      // The tree was checked before any visitor ran, so the child can be
      // skipped from its start.
      c.pos = start
      skip(c, depth)
    }
    return out
  } catch (e) {
    if (e instanceof Malformed) {
      return err(malformed())
    }
    // A visitor threw. Move to the end of the child before the exception
    // leaves. A parent visitor that catches it then reads its next child
    // from where that child starts.
    c.pos = start
    skip(c, depth)
    throw e
  } finally {
    c.active = outer
  }
}

/**
 * Reads the elements of one sequence, in order. A visitor's `sequence`
 * method is given one. The elements the visitor does not read are skipped
 * when the method returns. The reader works only inside that method, and
 * not while one of its elements is being read.
 */
export class SequenceReader {
  /** @internal */
  left: number

  /** @internal */
  constructor(
    private readonly cursor: Cursor,
    private readonly depth: number,
    count: number,
  ) {
    this.left = count
  }

  /** How many elements have not been read. */
  remaining(): number {
    return this.left
  }

  /**
   * Reads the next element with `visitor`. Returns `undefined` when the
   * sequence has no more elements.
   */
  next<T>(visitor: Visitor<T>): Result<T, RecipherError> | undefined {
    if (this.cursor.active !== this) {
      return err(misuse('a SequenceReader was used outside its visitor method'))
    }
    if (this.left === 0) {
      return undefined
    }
    this.left -= 1
    return child(this.cursor, this.depth + 1, visitor)
  }
}

/**
 * Reads the entries of one map, in the order they were written. A
 * visitor's `map` method is given one. Read a key with `nextKey`, then
 * read its value with `nextValue` or pass over it with `skipValue`. A value
 * that is not read before the next key is skipped, as are the entries left
 * when the method returns. The reader works only inside that method, and
 * not while one of its values is being read.
 *
 * The keys of one map are all different: `decodeCipherText` refuses a
 * repeated key before any visitor runs.
 */
export class MapReader {
  /** @internal */
  left: number
  private pending = false

  /** @internal */
  constructor(
    private readonly cursor: Cursor,
    private readonly depth: number,
    count: number,
  ) {
    this.left = count
  }

  /** How many entries have not been read. An entry whose key was read counts as read. */
  remaining(): number {
    return this.left
  }

  /**
   * Reads the key of the next entry. Returns `undefined` when the map has
   * no more entries.
   */
  nextKey(): Result<string, RecipherError> | undefined {
    if (this.cursor.active !== this) {
      return err(misuse('a MapReader was used outside its visitor method'))
    }
    if (this.pending) {
      const skipped = this.skipValue()
      if (skipped.isErr()) {
        return err(skipped.error)
      }
    }
    if (this.left === 0) {
      return undefined
    }
    try {
      const key = this.cursor.key()
      this.left -= 1
      this.pending = true
      return ok(key)
    } catch {
      return err(malformed())
    }
  }

  /** Reads, with `visitor`, the value of the key that `nextKey` returned last. */
  nextValue<T>(visitor: Visitor<T>): Result<T, RecipherError> {
    if (this.cursor.active !== this) {
      return err(misuse('a MapReader was used outside its visitor method'))
    }
    if (!this.pending) {
      return err(misuse('nextValue was called before nextKey returned a key'))
    }
    this.pending = false
    return child(this.cursor, this.depth + 1, visitor)
  }

  /** Passes over the value of the key that `nextKey` returned last. */
  skipValue(): Result<undefined, RecipherError> {
    if (this.cursor.active !== this) {
      return err(misuse('a MapReader was used outside its visitor method'))
    }
    if (!this.pending) {
      return err(misuse('skipValue was called before nextKey returned a key'))
    }
    this.pending = false
    try {
      skip(this.cursor, this.depth + 1)
      return ok(undefined)
    } catch {
      return err(malformed())
    }
  }

  /** @internal Passes over the entries the visitor did not read. */
  skipRest(): Result<undefined, RecipherError> {
    for (;;) {
      const key = this.nextKey()
      if (key === undefined) {
        return ok(undefined)
      }
      if (key.isErr()) {
        return err(key.error)
      }
    }
  }
}

/**
 * A ciphertext tree for `encodeCipherText`: one node, with its children.
 * A map's entries are written in the order given.
 */
export type CipherTextNode =
  | { readonly kind: 'sealed'; readonly leaf: Uint8Array }
  | { readonly kind: 'sequence'; readonly elements: readonly CipherTextNode[] }
  | {
      readonly kind: 'map'
      readonly entries: readonly (readonly [string, CipherTextNode])[]
    }
  | { readonly kind: 'emptySequence'; readonly marker: Uint8Array }
  | { readonly kind: 'emptyMap'; readonly marker: Uint8Array }
  | { readonly kind: 'passthrough'; readonly frame: Uint8Array }
  | { readonly kind: 'term'; readonly term: Uint8Array }
  | { readonly kind: 'label'; readonly frame: Uint8Array }

/** A failure inside the encoder. It never leaves this module. */
class Unencodable {
  constructor(readonly reason: string) {}
}

/** The transport bytes as they are written. */
class Writer {
  private buf = new Uint8Array(256)
  len = 0

  private reserve(n: number): void {
    if (this.len + n <= this.buf.length) {
      return
    }
    let size = this.buf.length * 2
    while (size < this.len + n) {
      size *= 2
    }
    const next = new Uint8Array(size)
    next.set(this.buf.subarray(0, this.len))
    // The old buffer may hold a passthrough's plaintext: wipe it.
    this.buf.fill(0)
    this.buf = next
  }

  byte(b: number): void {
    this.reserve(1)
    this.buf[this.len] = b
    this.len += 1
  }

  u32(n: number): void {
    if (!Number.isInteger(n) || n < 0 || n > MAX_U32) {
      throw new Unencodable('a length does not fit in 32 bits')
    }
    this.reserve(4)
    this.buf[this.len] = n & 0xff
    this.buf[this.len + 1] = (n >>> 8) & 0xff
    this.buf[this.len + 2] = (n >>> 16) & 0xff
    this.buf[this.len + 3] = (n >>> 24) & 0xff
    this.len += 4
  }

  chunk(bytes: Uint8Array): void {
    this.u32(bytes.length)
    this.reserve(bytes.length)
    this.buf.set(bytes, this.len)
    this.len += bytes.length
  }

  /** The bytes written, in a buffer of their own. Wipes the working buffer. */
  finish(): Uint8Array {
    const out = this.buf.slice(0, this.len)
    this.buf.fill(0)
    return out
  }

  /** Wipes the working buffer, for an encode that failed. */
  discard(): void {
    this.buf.fill(0)
  }
}

/** Whether `text` has an unpaired surrogate, which UTF-8 cannot encode. */
function unpairedSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i)
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1
        continue
      }
      return true
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true
    }
  }
  return false
}

const UTF8 = new TextEncoder()

function encodeNode(w: Writer, node: CipherTextNode, depth: number): void {
  if (depth > MAX_DEPTH) {
    throw new Unencodable('the tree is nested deeper than MAX_DEPTH')
  }
  if (typeof node !== 'object' || node === null) {
    throw new Unencodable('a node is not an object')
  }
  switch (node.kind) {
    case 'sealed':
      w.byte(SEALED)
      w.chunk(bytesOf(node.leaf))
      return
    case 'emptySequence':
      w.byte(EMPTY_SEQUENCE)
      w.chunk(bytesOf(node.marker))
      return
    case 'emptyMap':
      w.byte(EMPTY_MAP)
      w.chunk(bytesOf(node.marker))
      return
    case 'term':
      w.byte(TERM)
      w.chunk(bytesOf(node.term))
      return
    case 'passthrough':
    case 'label': {
      // A label's value is a frame, written as a passthrough's is.
      if (depth + 1 > MAX_DEPTH) {
        throw new Unencodable('the tree is nested deeper than MAX_DEPTH')
      }
      const frame = bytesOf(node.frame)
      if (frame.length === 0) {
        throw new Unencodable(`a ${node.kind} has an empty frame`)
      }
      w.byte(node.kind === 'label' ? LABEL : PASSTHROUGH)
      w.chunk(frame)
      return
    }
    case 'sequence': {
      const elements = listOf(node.elements)
      w.byte(SEQUENCE)
      w.u32(elements.length)
      for (let i = 0; i < elements.length; i++) {
        encodeNode(w, elements[i] as CipherTextNode, depth + 1)
      }
      return
    }
    case 'map': {
      const entries = listOf(node.entries)
      w.byte(MAP)
      w.u32(entries.length)
      const seen = new Set<string>()
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i]
        if (!Array.isArray(entry) || entry.length !== 2) {
          throw new Unencodable('a map entry is not a key and a node')
        }
        const key: unknown = entry[0]
        const value = entry[1] as CipherTextNode
        if (typeof key !== 'string') {
          throw new Unencodable('a map key is not a string')
        }
        if (seen.has(key)) {
          throw new Unencodable('a map has a repeated key')
        }
        if (unpairedSurrogate(key)) {
          throw new Unencodable('a map key is not valid Unicode text')
        }
        seen.add(key)
        w.chunk(UTF8.encode(key))
        encodeNode(w, value, depth + 1)
      }
      return
    }
    default:
      throw new Unencodable('a node has an unknown kind')
  }
}

/**
 * Whether `value` is a `Uint8Array` or a `Buffer`, from this JavaScript
 * environment or another one, such as a `vm` context. `instanceof` is true
 * only for this environment's.
 */
export function isUint8Array(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) &&
    Object.prototype.toString.call(value) === '[object Uint8Array]'
  )
}

/** Returns `value` when it is a `Uint8Array`. */
function bytesOf(value: unknown): Uint8Array {
  if (!isUint8Array(value)) {
    throw new Unencodable('a node holds bytes that are not a Uint8Array')
  }
  return value
}

/**
 * Returns `value` when it is an array with no hole. A hole would read
 * through the prototype chain.
 */
function listOf(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new Unencodable('a node holds a list that is not an array')
  }
  for (let i = 0; i < value.length; i++) {
    if (!Object.hasOwn(value, i)) {
      throw new Unencodable('a list has a hole')
    }
  }
  return value
}

/**
 * Writes `tree` as transport bytes, for a decrypt call.
 *
 * The encoder refuses what `decodeCipherText` refuses, so the bytes it
 * writes always read back. It returns an `Err` with the code
 * `recipher_js::unencodable_tree` for a tree nested deeper than
 * `MAX_DEPTH`, a repeated map key, a map key with an unpaired surrogate, a
 * passthrough or a label with an empty frame, or a length that does not
 * fit in 32 bits. It returns the same code for a value that is not a
 * `CipherTextNode`, such as `null`, bytes that are not a `Uint8Array`, or
 * an array with a hole. The encoder does not check the frame of a
 * passthrough or of a label. Rust checks it. The encoder never throws.
 *
 * The encoder wipes each working buffer it grows out of, and the working
 * buffer when it returns. The bytes it returns are the caller's to wipe.
 */
export function encodeCipherText(
  tree: CipherTextNode,
): Result<Uint8Array, RecipherError> {
  const w = new Writer()
  try {
    encodeNode(w, tree, 0)
  } catch (e) {
    w.discard()
    // Anything else thrown is from a value that is not a tree, such as a
    // getter. Its message could hold a value, so it is not kept.
    const message =
      e instanceof Unencodable ? e.reason : 'the value is not a ciphertext tree'
    return err(new RecipherError({ code: UNENCODABLE_TREE, message }))
  }
  return ok(w.finish())
}
