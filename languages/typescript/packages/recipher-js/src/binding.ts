/**
 * Loads the language binding: the compiled Rust code that Node loads from
 * `recipher.node`. napi-rs is the Rust framework the binding is written
 * with, and it writes the binding's declarations to `native.d.ts`. Those
 * declarations are internal to the package.
 *
 * The binding has native handles and plain calls on them. Each call that
 * can fail returns a `Native.Result`, a plain object that `settled` in
 * `./native-result` turns into a `Result`. The classes an application uses are
 * the TypeScript classes in `./cipher`, over those handles.
 *
 * The binding needs one thing from this module: the factory that the
 * wrapper classes' static `from(text)` calls (`installWrapperFrom`). Node
 * loads the binding once per process, and the ECMAScript module (ESM)
 * build and the CommonJS build of this package share it. The first build
 * to load installs its factory, and the binding keeps it.
 *
 * The binding is loaded when this module is imported. If it does not
 * load, every call returns an `Err` and none throws. The same happens when
 * the binding reports a binding interface version other than this
 * TypeScript's. The binding interface version is a number that the binding
 * and this TypeScript both state. The two numbers must match.
 */
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type * as Native from '../native'
import { type RecipherError, sdkError } from './error'
import { settled } from './native-result'
import { err, ok, type Result } from './result'

/**
 * The binding interface version of this TypeScript. The binding must report
 * the same number, `BINDING_INTERFACE` in `crate/src/lib.rs`. So `load`
 * refuses a binding built from older or newer code, instead of calling a
 * method whose arguments or result changed shape. Add 1 to the number here
 * and in the crate when a class, a method, or a returned value of the binding
 * changes shape after a release. A change between releases needs no new
 * number, because no binding was released with the old shape.
 */
export const BINDING_INTERFACE = 1

/** The language binding's exports, as `native.d.ts` declares them. */
export type Binding = typeof Native

/** The exports that `load` checks the binding has. */
const EXPORTS = [
  'Cipher',
  'Keyset',
  'Ciphertext',
  'RecordPlan',
  'Json',
  'bindingInterface',
  'createTesting',
  'installWrapperFrom',
  'wrapperFrom',
  'json',
  'RcDate',
  'RcTimestamp',
  'RcDecimal',
  'RcUuid',
] as const

/**
 * Load the language binding at `path` with `require`. Then check that this
 * TypeScript can call it: the binding must export every name in
 * `EXPORTS`, and report the binding interface version `BINDING_INTERFACE`.
 * Then give the binding the factory for the wrapper classes, and freeze its
 * classes.
 */
export function load(
  require: (path: string) => unknown,
  path: string,
): Result<Binding, RecipherError> {
  let exported: unknown
  try {
    exported = require(path)
  } catch {
    return err(
      sdkError(
        'recipher_js::load',
        `the native build of @cipherstash/recipher did not load from ${path}. ` +
          'Build it with `pnpm --filter @cipherstash/recipher build:debug`.',
      ),
    )
  }
  if (
    typeof exported !== 'object' ||
    exported === null ||
    !EXPORTS.every(
      (name) => typeof Reflect.get(exported as object, name) === 'function',
    )
  ) {
    return err(
      sdkError(
        'recipher_js::load',
        'the native build of @cipherstash/recipher does not export its classes',
      ),
    )
  }
  // The check above found a function for every name in `EXPORTS`, as
  // `Binding` declares.
  const binding = exported as Binding
  let version: unknown
  try {
    version = binding.bindingInterface()
  } catch {
    version = undefined
  }
  if (version !== BINDING_INTERFACE) {
    return err(
      sdkError(
        'recipher_js::binding_interface',
        `the native build implements binding interface ${String(version)}, ` +
          `and this TypeScript needs ${BINDING_INTERFACE}`,
      ),
    )
  }
  try {
    binding.installWrapperFrom((name, text) =>
      settled(binding.wrapperFrom(name, text)),
    )
  } catch {
    return err(
      sdkError(
        'recipher_js::load',
        'the native build of @cipherstash/recipher refused the factory for the wrapper classes',
      ),
    )
  }
  for (const cls of [
    binding.Cipher,
    binding.Keyset,
    binding.Ciphertext,
    binding.RecordPlan,
    binding.Json,
  ]) {
    Object.freeze(cls.prototype)
    Object.freeze(cls)
  }
  return ok(binding)
}

/** This package's language binding, loaded once, when this module is imported. */
export const binding: Result<Binding, RecipherError> = load(
  createRequire(import.meta.url),
  join(dirname(fileURLToPath(import.meta.url)), '..', 'recipher.node'),
)
