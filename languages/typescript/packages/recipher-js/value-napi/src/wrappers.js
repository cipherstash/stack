// The wrapper classes for the scalars JavaScript has no type of its own
// for. Evaluated once per environment by `wrappers.rs`, which keeps the
// classes and recognises instances with `instanceof`.
//
// A wrapper holds its text and nothing else. `value` is an own, enumerable,
// read-only property, so `JSON.stringify`, `structuredClone` and a deep
// equality see it.
//
// An application makes an instance with the static `from(text)`, which
// returns what the factory installed from Rust returns: for the SDK, a
// `Result`. The factory checks the text with the rule `encrypt` uses, so
// an instance that `from` made is valid. The constructor takes a token that
// only this script holds, so `new RcDate(..)` is not a way to make one: it
// throws a `TypeError` that names `from`. Rust makes an instance with
// `make`, for a decrypted value. The text is still checked when the value
// is encrypted, because `Object.create` makes an object that `instanceof`
// accepts without the constructor.
//
// Everything the constructor needs from the global object is captured
// here, when the script is evaluated, and the classes, their prototypes and
// every instance are frozen. So a later change to `Object.prototype` or to
// a class (a polluted `writable`, a `Symbol.hasInstance` override) cannot
// make `value` writable, break construction during a decrypt, or turn a
// plain `{ value }` object back into a wrapper.
;(() => {
  // biome-ignore lint/suspicious/noRedundantUseStrict: wrappers.rs runs this file as a classic script, not a module, so the directive is what makes it strict.
  'use strict'
  const defineProperty = Object.defineProperty
  const freeze = Object.freeze
  const getPrototypeOf = Object.getPrototypeOf
  const objectPrototype = Object.prototype
  const apply = Reflect.apply
  // Methods and getters that throw on any receiver but their own type, so a
  // call that returns is a brand check a prototype cannot forge.
  const getter = (proto, name) =>
    Object.getOwnPropertyDescriptor(proto, name).get
  const brands = freeze([
    Map.prototype.has,
    Set.prototype.has,
    WeakMap.prototype.has,
    WeakSet.prototype.has,
    getter(RegExp.prototype, 'source'),
    getter(ArrayBuffer.prototype, 'byteLength'),
    getter(SharedArrayBuffer.prototype, 'byteLength'),
  ])
  const brandCount = brands.length
  // The token the constructor takes. Only this script holds it.
  const token = freeze({ __proto__: null })
  // The function `from` calls, installed once from Rust. Until then, `from`
  // throws, as every call of a binding loaded without its package does.
  let factory = null
  const isSlotted = (value) => {
    for (let i = 0; i < brandCount; i++) {
      try {
        apply(brands[i], value, [undefined])
        return true
      } catch {
        // Not this collection type.
      }
    }
    return false
  }
  const define = (name) => {
    const cls = {
      [name]: class {
        constructor(key, value) {
          if (key !== token) {
            throw new TypeError(
              `${name} has no public constructor. Make one with ${name}.from(text), which returns a Result.`,
            )
          }
          defineProperty(this, 'value', {
            __proto__: null,
            value,
            enumerable: true,
          })
          freeze(this)
        }
        static from(text) {
          if (factory === null) {
            throw new TypeError(
              `${name}.from needs the factory that @cipherstash/recipher installs when it loads its language binding`,
            )
          }
          return factory(name, text)
        }
        toJSON() {
          return this.value
        }
        toString() {
          return this.value
        }
        [Symbol.for('nodejs.util.inspect.custom')]() {
          return `${name}(${this.value})`
        }
      },
    }[name]
    freeze(cls.prototype)
    return freeze(cls)
  }
  const classes = freeze({
    __proto__: null,
    RcDate: define('RcDate'),
    RcTimestamp: define('RcTimestamp'),
    RcDecimal: define('RcDecimal'),
    RcUuid: define('RcUuid'),
  })
  return freeze({
    __proto__: null,
    RcDate: classes.RcDate,
    RcTimestamp: classes.RcTimestamp,
    RcDecimal: classes.RcDecimal,
    RcUuid: classes.RcUuid,
    // A new instance of the class `name` holding `value`, for Rust only. The
    // text is not checked here: Rust passes text it built or checked.
    make: (name, value) => new classes[name](token, value),
    // Sets the function `from` calls, once. Returns whether it was set: a
    // second call keeps the first function.
    install: (fn) => {
      if (factory !== null || typeof fn !== 'function') {
        return false
      }
      factory = fn
      return true
    },
    // Whether a value is a plain object: prototype `Object.prototype` or
    // `null`. Asked through `Object.getPrototypeOf`, not `napi_get_prototype`,
    // because the latter reads a Proxy's own map and reports `null` for
    // every proxy; this runs the proxy's trap instead, so a proxied Map or
    // Date reports its target's prototype and is refused. A Map, Set,
    // WeakMap, WeakSet, RegExp or ArrayBuffer is refused whatever its
    // prototype: its state is no own property, so given a plain prototype
    // it would read as an empty object.
    isPlain: (value) => {
      const proto = getPrototypeOf(value)
      return (proto === null || proto === objectPrototype) && !isSlotted(value)
    },
  })
})()
