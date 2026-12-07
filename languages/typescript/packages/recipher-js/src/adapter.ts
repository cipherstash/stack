/**
 * Loads the adapter: the compiled Rust code that Node loads from
 * `recipher.node`. The adapter is written with napi-rs, a Rust
 * framework. napi-rs writes the adapter's declarations to
 * `native.d.ts`. Those declarations are internal to the package.
 *
 * The adapter has native handles and plain calls on them. Each call
 * that can fail returns a `Native.Result`, a plain object that `settled` in
 * `./native-result` turns into a `Result`. The classes an application uses are
 * the TypeScript classes in `./cipher`, over those handles.
 *
 * The adapter needs one thing from this module: the factory that the
 * wrapper classes' static `from(text)` calls (`installWrapperFrom`). Node
 * loads the adapter once per process, and the ECMAScript module (ESM)
 * build and the CommonJS build of this package share it. The first build
 * to load installs its factory, and the adapter keeps it.
 *
 * The adapter is loaded when this module is imported. If it does not
 * load, every call returns an `Err` and none throws. The same happens when the
 * adapter reports an adapter interface version other than this
 * TypeScript's. The adapter interface version is a number that the
 * adapter and this TypeScript both state. The two numbers must match.
 */
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type * as Native from '../native'
import { type RecipherError, sdkError } from './error'
import { settled } from './native-result'
import { err, ok, type Result } from './result'

/**
 * The adapter interface version of this TypeScript. The adapter must
 * report the same number, `ADAPTER_INTERFACE` in `crate/src/lib.rs`. So `load`
 * refuses an adapter built from older or newer code, instead of calling
 * a method whose arguments or result changed shape.
 *
 * After a release, add 1 to the number here and in the crate when the
 * adapter changes shape. A changed class, method or returned value
 * is a change of shape. A change between releases needs no new number,
 * because no adapter was released with the old shape.
 */
export const ADAPTER_INTERFACE = 1

/** The adapter's exports, as `native.d.ts` declares them. */
export type Adapter = typeof Native

/** The exports that `load` checks the adapter has. */
const EXPORTS = [
  'Cipher',
  'Keyset',
  'Ciphertext',
  'RecordPlan',
  'Json',
  'adapterInterface',
  'passthroughFrame',
  'passthroughValue',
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
 * Load the adapter at `path` with `require`. Then check that this
 * TypeScript can call it: the adapter must export every name in
 * `EXPORTS`, and report the adapter interface version `ADAPTER_INTERFACE`. Then
 * give the adapter the factory for the wrapper classes, and freeze its
 * classes.
 */
export function load(
  require: (path: string) => unknown,
  path: string,
): Result<Adapter, RecipherError> {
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
  // `Adapter` declares.
  const adapter = exported as Adapter
  let version: unknown
  try {
    version = adapter.adapterInterface()
  } catch {
    version = undefined
  }
  if (version !== ADAPTER_INTERFACE) {
    return err(
      sdkError(
        'recipher_js::adapter_interface',
        `the native build implements adapter interface ${String(version)}, ` +
          `and this TypeScript needs ${ADAPTER_INTERFACE}`,
      ),
    )
  }
  try {
    adapter.installWrapperFrom((name, text) =>
      settled(adapter.wrapperFrom(name, text)),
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
    adapter.Cipher,
    adapter.Keyset,
    adapter.Ciphertext,
    adapter.RecordPlan,
    adapter.Json,
  ]) {
    Object.freeze(cls.prototype)
    Object.freeze(cls)
  }
  return ok(adapter)
}

/**
 * This package's adapter, loaded once, when this module is
 * imported.
 */
export const adapter: Result<Adapter, RecipherError> = load(
  createRequire(import.meta.url),
  join(dirname(fileURLToPath(import.meta.url)), '..', 'recipher.node'),
)
