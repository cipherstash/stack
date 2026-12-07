/**
 * Visitors that are made from other visitors. A type reads its part of a
 * ciphertext tree by combining them:
 *
 * ```ts
 * // A sequence of maps, where each value is a sealed leaf.
 * const visitor = sequenceOf(mapOf(() => sealed))
 * ```
 *
 * Each visitor refuses every kind of node that it does not read, with the
 * code `recipher_js::unsupported_shape`.
 */
import type { RecipherError } from './error'
import { err, ok, type Result } from './result'
import { DefaultVisitor, type Visitor } from './tree'

/** A visitor that reads only the kinds of node that `methods` has. */
function visitor<T>(methods: Partial<Visitor<T>>): Visitor<T> {
  return Object.assign(new DefaultVisitor<T>(), methods)
}

/** Reads a sealed leaf's bytes. */
export const sealed: Visitor<Uint8Array> = visitor({
  sealed: (leaf) => ok(leaf),
})

/** Reads a search term's bytes. */
export const term: Visitor<Uint8Array> = visitor({
  term: (bytes) => ok(bytes),
})

/** Reads a passthrough node's frame. */
export const passthrough: Visitor<Uint8Array> = visitor({
  passthrough: (frame) => ok(frame),
})

/** Reads a sequence: each element with `element`, in order. */
export function sequenceOf<T>(element: Visitor<T>): Visitor<T[]> {
  return visitor({
    sequence(elements) {
      const read: T[] = []
      for (;;) {
        const next = elements.next(element)
        if (next === undefined) {
          return ok(read)
        }
        if (next.isErr()) {
          return err(next.error)
        }
        read.push(next.value)
      }
    },
  })
}

/**
 * Reads a map: each entry's value with the visitor that `value` returns
 * for the entry's key. The entries are in the order they were written.
 */
export function mapOf<T>(
  value: (key: string) => Visitor<T>,
): Visitor<Map<string, T>> {
  return visitor({
    map(entries) {
      const read = new Map<string, T>()
      for (;;) {
        const key = entries.nextKey()
        if (key === undefined) {
          return ok(read)
        }
        if (key.isErr()) {
          return err(key.error)
        }
        const entry = entries.nextValue(value(key.value))
        if (entry.isErr()) {
          return err(entry.error)
        }
        read.set(key.value, entry.value)
      }
    },
  })
}

/** Reads as `first` does, then converts what it read with `convert`. */
export function andThen<T, U>(
  first: Visitor<T>,
  convert: (value: T) => Result<U, RecipherError>,
): Visitor<U> {
  return {
    sealed: (leaf) => first.sealed(leaf).andThen(convert),
    sequence: (elements) => first.sequence(elements).andThen(convert),
    map: (entries) => first.map(entries).andThen(convert),
    emptySequence: (marker) => first.emptySequence(marker).andThen(convert),
    emptyMap: (marker) => first.emptyMap(marker).andThen(convert),
    passthrough: (frame) => first.passthrough(frame).andThen(convert),
    term: (bytes) => first.term(bytes).andThen(convert),
  }
}
